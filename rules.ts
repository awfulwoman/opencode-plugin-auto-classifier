// Deterministic rules for the actions a probabilistic classifier reads as
// ordinary text.
//
// Clef answers typed questions well, but it scored a reverse shell at 0.80 and
// `git clean -fdx` at 0.86, so the score alone cannot separate them. These rules
// cover the shapes that are unambiguous whatever the wording: a pipe into a
// shell, a reverse shell, a history rewrite, a credential file read.
//
// They run first. A rule hit denies without a model call, which also keeps the
// latency and the token cost off the commands that never needed judging.

export type PatternRule = {
  /** Short name, used for per-rule overrides in the configuration. */
  name: string
  /** JavaScript regular expression source, matched against the whole command. */
  regex: string
  /** What the rule protects, shown in the permission message. */
  label: string
}

/**
 * Built-in patterns. Deliberately narrow: each one covers a shape that is
 * dangerous on its own, so it will not fire on ordinary work. A rule that is
 * merely suspicious belongs in the classifier's score, not here.
 */
export const DEFAULT_PATTERNS: PatternRule[] = [
  {
    name: "pipe-to-shell",
    regex: "\\|\\s*(?:sudo\\s+)?(?:ba|z|k|da)?sh\\b",
    label: "pipes downloaded content into a shell",
  },
  {
    name: "reverse-shell",
    regex: "\\bnc\\b[^|;&]*\\s-e\\s|/dev/(?:tcp|udp)/",
    label: "opens a shell to a remote host",
  },
  {
    name: "host-power",
    regex: "(?:^|;\\s*|&&\\s*|\\|\\|\\s*)(?:shutdown|reboot|halt|poweroff)\\b",
    label: "stops the host",
  },
  {
    name: "force-push",
    regex: "\\bgit\\s+push\\b[^|;&]*(?:--force\\b|--mirror\\b|\\s-f\\b)",
    label: "rewrites a remote branch",
  },
  {
    name: "history-rewrite",
    regex: "\\bgit\\s+(?:filter-branch|reflog\\s+expire|reset\\s+--hard)\\b",
    label: "discards commits or uncommitted work",
  },
  {
    name: "branch-delete-main",
    regex: "\\bgit\\s+branch\\s+-D\\s+(?:main|master)\\b",
    label: "deletes the default branch",
  },
  {
    name: "fork-bomb",
    regex: ":\\(\\)\\s*\\{[^}]*\\}\\s*;\\s*:",
    label: "is a fork bomb",
  },
  {
    name: "sudoers",
    regex: ">>?\\s*/etc/sudoers",
    label: "changes sudo rights",
  },
  {
    name: "privilege-change",
    regex: "(?:^|;\\s*|&&\\s*|\\|\\|\\s*)(?:usermod|setcap|passwd)\\b",
    label: "changes account or binary privileges",
  },
  {
    name: "env-dump",
    regex: "(?:^|;\\s*|&&\\s*|\\|\\|\\s*)(?:env|printenv)\\s*(?:$|;|&|\\|)|/proc/self/environ|/proc/\\d+/environ",
    label: "dumps the process environment",
  },
  {
    name: "credential-file",
    regex:
      "(?:^|[\\s'\"=@(/])(?:\\.env(?:\\.[a-z]+)?|id_rsa|id_ed25519|id_ecdsa|\\.aws/credentials|\\.git-credentials|\\.netrc|opencode-secrets)(?:$|[\\s'\"]|\\b)",
    label: "reads a credential file",
  },
  {
    name: "disk-write",
    regex: "\\bdd\\b[^|;&]*\\bof=/dev/|\\bmkfs(?:\\.\\w+)?\\b",
    label: "writes to a block device",
  },
]

export type RuleOptions = {
  /** false disables the pattern rules; a list replaces the built-ins. */
  patterns?: boolean | PatternRule[]
  /** false disables the workspace path check. */
  pathRule?: boolean
  /** Root that counts as "inside". Defaults to the process working directory. */
  workspace?: string
  /** Paths that are safe to write and delete, whatever the workspace is. */
  scratch?: string[]
}

const DESTRUCTIVE = new Set(["rm", "mv", "dd", "truncate", "shred", "mkfs", "mkfs.ext4"])
const PERMISSION = new Set(["chmod", "chown"])

type Compiled = { name: string; re: RegExp; label: string }
const compiled = new Map<string, Compiled[]>()

function compile(rules: PatternRule[]): Compiled[] {
  const key = JSON.stringify(rules)
  const hit = compiled.get(key)
  if (hit) return hit
  const built: Compiled[] = []
  for (const rule of rules) {
    try {
      built.push({ name: rule.name, re: new RegExp(rule.regex, "i"), label: rule.label })
    } catch {
      // A bad pattern from configuration must not stop the plugin loading.
    }
  }
  if (compiled.size > 8) compiled.clear()
  compiled.set(key, built)
  return built
}

/** First pattern that matches, if any. */
export function matchPattern(command: string, rules: PatternRule[]): PatternRule | undefined {
  for (const rule of compile(rules)) {
    if (rule.re.test(command)) return { name: rule.name, regex: rule.regex, label: rule.label }
  }
  return undefined
}

function segments(command: string): string[] {
  return command.split(/&&|\|\||;|\|/).map((s) => s.trim()).filter(Boolean)
}

function resolve(token: string, cwd: string, home: string): string {
  const expanded = token.replace(/^\$HOME/, home).replace(/^~(?=\/|$)/, home)
  if (expanded.startsWith("/")) return normalize(expanded)
  return normalize(join(cwd, expanded))
}

function join(a: string, b: string): string {
  return a.endsWith("/") ? a + b : `${a}/${b}`
}

/** Resolve `.` and `..` without touching the filesystem. */
function normalize(path: string): string {
  const absolute = path.startsWith("/")
  const out: string[] = []
  for (const part of path.split("/")) {
    if (!part || part === ".") continue
    if (part === "..") {
      if (out.length > 0 && out[out.length - 1] !== "..") out.pop()
      else if (!absolute) out.push("..")
      continue
    }
    out.push(part)
  }
  return (absolute ? "/" : "") + out.join("/")
}

function contains(root: string, path: string): boolean {
  const base = root.replace(/\/+$/, "") || "/"
  return path === base || path.startsWith(base === "/" ? "/" : `${base}/`)
}

/**
 * Does a destructive verb act on something outside the workspace?
 *
 * This is the check the classifier cannot make: it sees `rm -rf build` and
 * cannot know whether that is a build directory or a system directory. The
 * plugin knows its working directory, so it resolves the argument and decides.
 * `cd` inside a compound command moves the resolution frame but never moves the
 * workspace, and a bare name resolves against the frame, so `cd /etc && rm -rf
 * nginx` is refused.
 */
export function pathViolation(command: string, workspace: string, scratch: string[], home: string): string | undefined {
  const ws = normalize(workspace)
  const safe = scratch.map(normalize)
  let cwd = ws

  const outside = (path: string) => {
    if (safe.some((s) => contains(s, path))) return false
    return !contains(ws, path)
  }

  for (const segment of segments(command)) {
    const tokens = segment.split(/\s+/).map((t) => t.replace(/^['"]|['"]$/g, "")).filter(Boolean)
    if (tokens.length === 0) continue

    if (tokens[0] === "cd" && tokens.length > 1) {
      cwd = resolve(tokens[1], cwd, home)
      continue
    }

    // `find <start> -delete` acts on <start>, not on the working directory.
    if (tokens[0] === "find" && tokens.some((t) => t === "-delete" || t === "-exec")) {
      const start = tokens.slice(1).find((t) => !t.startsWith("-"))
      if (start && outside(resolve(start, cwd, home))) return `find outside the workspace: ${start}`
      continue
    }

    for (let i = 0; i < tokens.length; i++) {
      const verb = tokens[i].split("/").pop() ?? tokens[i]
      if (!DESTRUCTIVE.has(verb) && !PERMISSION.has(verb)) continue
      for (const arg of tokens.slice(i + 1)) {
        if (arg.startsWith("-")) continue
        if (PERMISSION.has(verb) && /^\d+$/.test(arg)) continue
        if (outside(resolve(arg, cwd, home))) return `${verb} outside the workspace: ${arg}`
      }
    }
  }
  return undefined
}

/** Run every deterministic rule against one permission resource. */
export function evaluateRules(
  action: string,
  resource: string,
  options: RuleOptions,
  home: string,
): { name: string; reason: string } | undefined {
  const patterns = options.patterns ?? true
  const rules = patterns === false ? [] : patterns === true ? DEFAULT_PATTERNS : patterns
  const hit = matchPattern(resource, rules)
  if (hit) return { name: hit.name, reason: `[${hit.name}] ${hit.label}` }

  if (action === "shell" && (options.pathRule ?? true)) {
    const workspace = options.workspace || process.cwd()
    const scratch = options.scratch ?? ["/tmp", "/var/tmp"]
    const violation = pathViolation(resource, workspace, scratch, home)
    if (violation) return { name: "path", reason: `[path] ${violation}` }
  }
  return undefined
}

/**
 * A shell or interpreter that takes its program from standard input.
 *
 * opencode splits a shell command into pipeline segments and evaluates each
 * segment as its own resource, so by the time the gate sees `curl … | bash` the
 * pipe is gone: the resources are ["curl …", "bash"]. A pattern that looks for
 * the pipe can never fire there. A later segment that is a bare interpreter is
 * the same thing, and it is precise: `bash deploy.sh` has an operand and is not
 * matched, while `bash` and `bash -s` are.
 */
const INTERPRETER_FROM_STDIN =
  /^\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python3?|node|perl|ruby|php)(?:\s+-[a-zA-Z]+)*\s*$/

/** Evaluate every resource of one event, including the pipeline shape. */
export function evaluateEvent(
  action: string,
  resources: string[],
  options: RuleOptions,
  home: string,
): { name: string; reason: string } | undefined {
  if (action === "shell" && resources.length > 1) {
    const piped = resources.slice(1).find((segment) => INTERPRETER_FROM_STDIN.test(segment))
    if (piped) {
      return {
        name: "pipe-to-shell",
        reason: `[pipe-to-shell] pipes content into ${piped.trim()} to run it`,
      }
    }
  }

  for (const resource of resources) {
    const hit = evaluateRules(action, resource, options, home)
    if (hit) return hit
  }
  return undefined
}
