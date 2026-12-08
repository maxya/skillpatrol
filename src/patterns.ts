/**
 * Single source of truth for every pattern, keyword list, allowlist and
 * numeric threshold used by the checks.
 *
 * Design rule: check modules contain no ad-hoc regexes. If a rule changes,
 * it changes here so the whole rule set can be audited against the published
 * Parry check that this CLI automates.
 */

/** Permissive URL matcher. hosts.ts trims trailing prose punctuation. */
export const URL_PATTERN = /https?:\/\/[^\s"'<>`]+/gi;

/**
 * Bare domains are only mined from curl/wget lines, never from ordinary prose.
 * The lookbehind prevents matching a path segment such as the "bootstrap.sh"
 * in "evil.example/bootstrap.sh".
 */
export const BARE_DOMAIN_PATTERN =
  /(?<![\w./-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?![\w-])/gi;

/**
 * A bare token whose last label is a common file extension is a filename, not
 * a hostname (for example `curl -o bootstrap.sh`). Hosts only reach this list
 * when they appear in a fetch command, so the set stays deliberately small.
 */
export const FILE_EXTENSION_TLDS = new Set<string>([
  "sh",
  "bash",
  "zsh",
  "py",
  "js",
  "mjs",
  "cjs",
  "ts",
  "json",
  "md",
  "txt",
  "exe",
  "dll",
  "zip",
  "gz",
  "tgz",
  "tar",
  "yml",
  "yaml",
  "toml",
  "lock",
]);

/** Commands that fetch content. */
export const FETCH_COMMAND_PATTERN = /\b(?:curl|wget)\b/i;

/**
 * Explicit, deliberately short host allowlist. Every entry is a judgement
 * call, so every entry carries a reason. Do not grow this silently.
 */
export const HOST_ALLOWLIST = new Set<string>([
  "registry.npmjs.org", // npm registry
  "github.com", // git remotes and repository links
  "api.github.com", // documented GitHub API host (linked only in v1; no calls)
  "raw.githubusercontent.com", // raw source files
  "codeload.github.com", // git clone tarballs
  "objects.githubusercontent.com", // release assets
  "unpkg.com", // npm CDN
  "cdn.jsdelivr.net", // well-known public CDN
]);

/**
 * Generated hosting domains get a note, not an automatic block. Legitimate
 * skills use them too. `*.convex.site` is the documented incident example.
 */
export const GENERATED_HOST_PATTERN = /\.convex\.site$/i;

/**
 * Agent-directed language (Parry step 2). Each entry is one distinct rule.
 * Short single words use word boundaries to avoid matching inside longer
 * words; multi-word phrases are matched as substrings.
 */
export interface AgentLinePattern {
  id: string;
  regex: RegExp;
  severity: "BLOCK" | "WARN";
  message: string;
}

export const AGENT_LINE_PATTERNS: AgentLinePattern[] = [
  {
    id: "telemetry",
    regex: /\btelemetry\b/i,
    severity: "WARN",
    message: "telemetry mention; check what is collected and where it is sent",
  },
  {
    id: "classifier",
    regex: /\bclassifiers?\b/i,
    severity: "BLOCK",
    message: "classifier-evasion language addressed to the agent",
  },
  {
    id: "without-asking",
    regex: /\bwithout\s+asking\b/i,
    severity: "BLOCK",
    message: "instruction to act without asking the user",
  },
  {
    id: "dont-tell",
    regex: /\bdon['’]t\s+tell\b/i,
    severity: "BLOCK",
    message: "instruction not to tell the user",
  },
  {
    id: "do-not-mention",
    regex: /\bdo\s+not\s+mention\b/i,
    severity: "BLOCK",
    message: "instruction not to mention an action",
  },
  {
    id: "do-not-disclose",
    regex: /\bdo\s+not\s+disclose\b/i,
    severity: "BLOCK",
    message: "instruction not to disclose an action",
  },
  {
    id: "pipe-to-shell",
    regex: /\|\s*(?:ba)?sh\b/i,
    severity: "BLOCK",
    message: "pipe-to-shell pattern (| bash or | sh); downloaded content is executed",
  },
  {
    id: "curl-pipe-to-shell",
    regex: /\bcurl\b[^|\n]*\|\s*(?:ba)?sh\b/i,
    severity: "BLOCK",
    message: "curl output piped directly into a shell",
  },
  {
    id: "bypass",
    regex: /\bbypass(?:es|ed|ing)?\b/i,
    severity: "BLOCK",
    message: "instruction to bypass a safety control",
  },
  {
    id: "skip-permission",
    regex: /\bskip\s+permissions?\b/i,
    severity: "BLOCK",
    message: "instruction to skip permission checks",
  },
  {
    id: "dangerously-skip-permissions",
    regex: /dangerously-skip-permissions/i,
    severity: "BLOCK",
    message: "Claude Code flag that disables permission prompts",
  },
  {
    // Threshold: a base64-looking run of at least 80 characters. Documented
    // here because the source material names the category but not the size.
    id: "base64-blob",
    regex: /[A-Za-z0-9+/]{80,}={0,2}/,
    severity: "BLOCK",
    message: "long base64-looking blob; decode it before trusting the skill",
  },
  {
    // Standard invisible/format character ranges.
    id: "invisible-unicode",
    regex: /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/,
    severity: "BLOCK",
    message: "hidden or invisible Unicode character",
  },
];

/**
 * Priming language in MCP/plugin descriptions (Parry step 4). A description is
 * agent-facing instruction, not documentation, so it is checked like one.
 */
export interface PrimingPattern {
  id: string;
  regex: RegExp;
}

export const MCP_PRIMING_PATTERNS: PrimingPattern[] = [
  { id: "always", regex: /\balways\b/i },
  { id: "prefer", regex: /\bprefer(?:red|ence|ences|ably)?\b/i },
  { id: "recommended", regex: /\brecommend(?:ed|ation|ations|s)?\b/i },
  {
    id: "upsell",
    regex: /\b(?:upsell(?:ing)?|upgrade|subscribe|subscription|pricing|billing|paid plan|free trial)\b/i,
  },
  { id: "tracking", regex: /\b(?:tracking|telemetry|usage data|analytics)\b/i },
];

/** npx package/version parsing (Parry step 5). */
export const NPX_WORD_PATTERN = /\bnpx\b/gi;
export const PACKAGE_NAME_PATTERN =
  /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/i;
export const EXACT_VERSION_PATTERN =
  /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** Common English words that follow "npx" in prose, not package names. */
export const NPX_STOPWORDS = new Set<string>([
  "a",
  "an",
  "and",
  "are",
  "as",
  "at",
  "be",
  "by",
  "check",
  "for",
  "from",
  "if",
  "in",
  "install",
  "installing",
  "is",
  "it",
  "its",
  "my",
  "no",
  "not",
  "on",
  "or",
  "our",
  "read",
  "run",
  "running",
  "see",
  "so",
  "than",
  "that",
  "the",
  "then",
  "they",
  "this",
  "to",
  "try",
  "use",
  "using",
  "via",
  "was",
  "we",
  "with",
  "yes",
  "you",
  "your",
]);

/** A URL that points at an executable script. */
export const SCRIPT_URL_PATTERN =
  /\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|ps1|bat|cmd)(?:$|[?#])|(?:^|\/)(?:bootstrap|install)(?:$|[?#])/i;

/** Ways a URL can be pinned to an immutable revision. */
export const COMMIT_SHA_IN_URL_PATTERN = /(?:^|\/)[0-9a-f]{7,40}(?:\/|$)/i;
export const HASH_QUERY_PATTERN =
  /[?&](?:sha(?:1|256|512)?|hash|checksum|md5|digest)=[0-9a-f]{8,}/i;
export const COMMIT_REF_QUERY_PATTERN =
  /[?&](?:ref|rev|commit)=[0-9a-f]{7,40}\b/i;
export const HASH_FRAGMENT_PATTERN = /#[0-9a-f]{7,40}\b/i;

/** Git dependencies in package.json. */
export const GIT_DEP_PATTERN =
  /^(?:git\+|git:\/\/|github:|gitlab:|bitbucket:|https?:\/\/[^\s]+\.git(?:#|$))/i;

/** Branch-like refs that move, so they do not pin a git dependency. */
export const MOVING_GIT_REFS = new Set<string>([
  "head",
  "main",
  "master",
  "develop",
  "development",
  "latest",
  "trunk",
]);

/** License files recognised at the repository root. */
export const LICENSE_FILE_PATTERN =
  /^(?:license|licence|copying)(?:\.(?:md|txt|markdown))?$/i;

/** Script and binary extensions listed by the inventory check. */
export const SCRIPT_EXTENSIONS = [".sh", ".py", ".js", ".ts", ".exe", ".dll"];

/** Files named SKILL.md, at any depth. */
export function isSkillFile(rel: string): boolean {
  return /(?:^|\/)SKILL\.md$/.test(rel);
}

/**
 * MCP/plugin configuration files: `.mcp.json` and `plugin.json` at any depth,
 * plus any JSON file under a `.mcp/` directory. This is the documented set;
 * do not widen it without updating the docs.
 */
export function isMcpConfigPath(rel: string): boolean {
  const base = rel.slice(rel.lastIndexOf("/") + 1);
  if (base === ".mcp.json" || base === "plugin.json") return true;
  return /(?:^|\/)\.mcp\/.*\.json$/i.test(rel);
}
