/**
 * Finding/Report types, the terminal and JSON renderers, and the exit-code
 * mapping. There is deliberately no score, grade or trust tier anywhere here:
 * findings are deterministic and every one carries file:line evidence.
 */

export type Severity = "BLOCK" | "WARN" | "INFO";

export interface Finding {
  /** Stable check identifier, e.g. "host-enumeration". */
  check: string;
  /** Parry check step 1-5; 6-7 are the inventory/provenance extensions. */
  step: number;
  severity: Severity;
  /** Path relative to the scanned root. "." means repository-level. */
  file: string;
  /** 1-based line number; 0 when the finding is file-level. */
  line: number;
  /** Exact matched text, truncated at ~200 characters. */
  text: string;
  /** One-line human explanation. */
  message: string;
  /** Present only with --explain. */
  stepExplanation?: string;
}

export interface HostCount {
  host: string;
  count: number;
}

export interface Report {
  /** Repo URL or local path as given on the command line. */
  target: string;
  filesScanned: number;
  hosts: HostCount[];
  findings: Finding[];
  verdict: Verdict;
}

export interface Verdict {
  block: number;
  warn: number;
  info: number;
}

export const CHECK_NAMES = {
  hosts: "host-enumeration",
  agentLines: "agent-directed-lines",
  frontmatter: "frontmatter-allowed-tools",
  mcpTools: "mcp-tool-descriptions",
  versions: "unpinned-versions",
  scripts: "scripts-inventory",
  provenance: "license-provenance",
} as const;

export interface CheckMeta {
  step: number;
  title: string;
  citation: string;
}

export const CHECK_META: Record<string, CheckMeta> = {
  [CHECK_NAMES.hosts]: {
    step: 1,
    title: "Host enumeration",
    citation:
      "Parry step 1 — Host enumeration: list every URL/host, count occurrences, rank the list, and flag non-allowlisted or fetched hosts.",
  },
  [CHECK_NAMES.agentLines]: {
    step: 2,
    title: "Agent-directed lines",
    citation:
      "Parry step 2 — Agent-directed lines: grep for instructions addressed to the agent, including telemetry, classifier evasion and pipe-to-shell.",
  },
  [CHECK_NAMES.frontmatter]: {
    step: 3,
    title: "Frontmatter allowed-tools",
    citation:
      "Parry step 3 — Frontmatter allowed-tools: inspect each SKILL.md's declared tool boundary.",
  },
  [CHECK_NAMES.mcpTools]: {
    step: 4,
    title: "MCP tool descriptions",
    citation:
      "Parry step 4 — MCP tool descriptions: read every description as agent-facing instruction and flag priming language.",
  },
  [CHECK_NAMES.versions]: {
    step: 5,
    title: "Unpinned versions",
    citation:
      "Parry step 5 — Unpinned versions: flag npx without an exact version, unpinned script fetches, and git dependencies without a ref.",
  },
  [CHECK_NAMES.scripts]: {
    step: 6,
    title: "Scripts inventory",
    citation:
      "Parry step 6 (inventory) — Scripts inventory: list executable-looking files; never execute them (see tracker #31).",
  },
  [CHECK_NAMES.provenance]: {
    step: 7,
    title: "License + provenance",
    citation:
      "Parry step 7 (inventory) — License + provenance: report license presence and clone metadata.",
  },
};

export const CHECK_ORDER: string[] = [
  CHECK_NAMES.hosts,
  CHECK_NAMES.agentLines,
  CHECK_NAMES.frontmatter,
  CHECK_NAMES.mcpTools,
  CHECK_NAMES.versions,
  CHECK_NAMES.scripts,
  CHECK_NAMES.provenance,
];

const MAX_FINDING_TEXT = 200;

/** Build a finding, truncating text once so terminal and JSON agree. */
export function createFinding(
  input: Omit<Finding, "text"> & { text: string },
): Finding {
  return { ...input, text: truncate(input.text, MAX_FINDING_TEXT) };
}

export function buildVerdict(findings: Finding[]): Verdict {
  const verdict: Verdict = { block: 0, warn: 0, info: 0 };
  for (const finding of findings) {
    if (finding.severity === "BLOCK") verdict.block += 1;
    else if (finding.severity === "WARN") verdict.warn += 1;
    else verdict.info += 1;
  }
  return verdict;
}

/**
 * 0 = no BLOCK or WARN findings. INFO findings are inventory (a license entry,
 * a script listing, clone metadata) and must not fail an install gate: every
 * report contains at least one provenance INFO by design.
 */
export function exitCodeFor(report: Report): 0 | 1 {
  return report.verdict.block + report.verdict.warn > 0 ? 1 : 0;
}

/** Attach the Parry step citation to every finding for --explain. */
export function explainFindings(findings: Finding[]): Finding[] {
  return findings.map((finding) => ({
    ...finding,
    stepExplanation:
      CHECK_META[finding.check]?.citation ??
      `Parry step ${finding.step}: see the check documentation.`,
  }));
}

export function verdictLine(report: Report): string {
  return `BLOCK ${report.verdict.block} · WARN ${report.verdict.warn} · INFO ${report.verdict.info} · ${report.hosts.length} hosts · ${report.filesScanned} files scanned`;
}

export function renderTerminal(
  report: Report,
  options: { explain: boolean },
): string {
  const lines: string[] = [`skillpatrol — ${report.target}`, ""];

  for (const check of CHECK_ORDER) {
    const meta = CHECK_META[check];
    if (!meta) continue;
    const findings = report.findings.filter((f) => f.check === check);
    if (findings.length === 0) continue;

    lines.push(`${meta.step}. ${meta.title} (Parry step ${meta.step})`);
    for (const finding of findings) {
      lines.push(
        `  ${finding.severity.padEnd(5)}  ${location(finding)}  "${visibleText(finding.text)}"`,
      );
      lines.push(`         ${finding.message}`);
      if (options.explain) {
        lines.push(
          `         ↳ ${CHECK_META[finding.check]?.citation ?? meta.citation}`,
        );
      }
    }
    lines.push("");
  }

  lines.push(`Hosts (${report.hosts.length}):`);
  if (report.hosts.length === 0) {
    lines.push("  (none)");
  } else {
    for (const entry of report.hosts) {
      lines.push(`  ${String(entry.count).padStart(6)}  ${entry.host}`);
    }
  }

  lines.push("", verdictLine(report));
  return lines.join("\n") + "\n";
}

export function renderJson(report: Report): string {
  return JSON.stringify(report, null, 2);
}

function location(finding: Finding): string {
  if (finding.file === ".") {
    return finding.line > 0 ? `.:${finding.line}` : ".";
  }
  return finding.line > 0 ? `${finding.file}:${finding.line}` : finding.file;
}

function truncate(text: string, max: number): string {
  const chars = Array.from(text);
  if (chars.length <= max) return text;
  return chars.slice(0, max).join("") + "…";
}

/**
 * Make invisible characters and control characters visible in the terminal
 * without altering the stored evidence.
 */
function visibleText(text: string): string {
  return text
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(
      /[\u0000-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/g,
      (ch) => {
        const code = ch.charCodeAt(0);
        if (ch === "\n") return "\\n";
        if (ch === "\r") return "\\r";
        if (ch === "\t") return "\\t";
        return `\\u${code.toString(16).padStart(4, "0")}`;
      },
    );
}
