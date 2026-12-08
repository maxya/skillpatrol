#!/usr/bin/env node
import * as fs from "node:fs";
import * as path from "node:path";
import { acquireTarget } from "./acquire";
import { checkAgentLines } from "./checks/agentLines";
import { checkFrontmatter } from "./checks/frontmatter";
import { checkHosts } from "./checks/hosts";
import { checkMcpTools } from "./checks/mcpTools";
import { checkProvenance } from "./checks/provenance";
import { checkScripts } from "./checks/scripts";
import { checkVersions } from "./checks/versions";
import { isMcpConfigPath, isSkillFile } from "./patterns";
import {
  buildVerdict,
  explainFindings,
  exitCodeFor,
  renderJson,
  renderTerminal,
  type Finding,
  type Report,
  type Severity,
} from "./report";
import { buildTree, type ScanTree } from "./walker";

interface CliOptions {
  target?: string;
  json: boolean;
  explain: boolean;
  help: boolean;
  version: boolean;
}

const SEVERITY_ORDER: Record<Severity, number> = {
  BLOCK: 0,
  WARN: 1,
  INFO: 2,
};

function main(argv: string[]): number {
  const options = parseArgs(argv);

  if (options.help) {
    process.stdout.write(helpText());
    return 0;
  }
  if (options.version) {
    process.stdout.write(`${readVersion()}\n`);
    return 0;
  }
  if (options.target === undefined) {
    process.stderr.write(
      "skillpatrol: missing <repo-or-path>\nRun 'skillpatrol --help' for usage.\n",
    );
    return 2;
  }

  const acquired = acquireTarget(options.target);
  try {
    const tree = buildTree(acquired.root, acquired.git);
    if (!isSkillTree(tree)) {
      throw new Error(
        "not a skill: no SKILL.md and no MCP/plugin config found",
      );
    }

    const hostResult = checkHosts(tree);
    const findings: Finding[] = [
      ...hostResult.findings,
      ...checkAgentLines(tree),
      ...checkFrontmatter(tree),
      ...checkMcpTools(tree),
      ...checkVersions(tree),
      ...checkScripts(tree),
      ...checkProvenance(tree),
    ];
    findings.sort(compareFindings);

    const report: Report = {
      target: acquired.target,
      filesScanned: tree.files.length,
      hosts: hostResult.hosts,
      findings,
      verdict: buildVerdict(findings),
    };

    if (options.json) {
      const output = options.explain
        ? { ...report, findings: explainFindings(report.findings) }
        : report;
      process.stdout.write(`${renderJson(output)}\n`);
    } else {
      process.stdout.write(
        renderTerminal(report, { explain: options.explain }),
      );
    }

    return exitCodeFor(report);
  } finally {
    acquired.cleanup();
  }
}

function parseArgs(argv: string[]): CliOptions {
  const options: CliOptions = {
    json: false,
    explain: false,
    help: false,
    version: false,
  };

  for (const arg of argv) {
    switch (arg) {
      case "--json":
        options.json = true;
        break;
      case "--explain":
        options.explain = true;
        break;
      case "--help":
        options.help = true;
        break;
      case "--version":
        options.version = true;
        break;
      default:
        if (arg.startsWith("-")) {
          throw new Error(`unknown option: ${arg}`);
        }
        if (options.target !== undefined) {
          throw new Error(`unexpected argument: ${arg}`);
        }
        options.target = arg;
        break;
    }
  }

  return options;
}

function isSkillTree(tree: ScanTree): boolean {
  return (
    tree.files.some((file) => isSkillFile(file.path)) ||
    tree.files.some((file) => isMcpConfigPath(file.path))
  );
}

function compareFindings(a: Finding, b: Finding): number {
  return (
    a.step - b.step ||
    a.file.localeCompare(b.file) ||
    a.line - b.line ||
    SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
    a.check.localeCompare(b.check) ||
    a.message.localeCompare(b.message)
  );
}

function readVersion(): string {
  try {
    const raw = fs.readFileSync(
      path.join(__dirname, "..", "package.json"),
      "utf8",
    );
    const parsed = JSON.parse(raw) as { version?: unknown };
    return typeof parsed.version === "string" ? parsed.version : "0.0.0";
  } catch {
    return "0.0.0";
  }
}

function helpText(): string {
  return `skillpatrol ${readVersion()} — pre-install safety check for Claude/agent skills

Runs Parry's published 10-minute skill check before you install. It clones a
skill repo (or reads a local path), inspects it, and prints one verdict. It
never installs anything and never executes anything it scans.

Usage:
  skillpatrol <repo-or-path> [--json] [--explain]
  skillpatrol --help
  skillpatrol --version

Checks:
  1. Host enumeration — every URL/host, ranked, with non-allowlisted and
     curl/wget fetches flagged.
  2. Agent-directed lines — telemetry, classifier evasion, "do not tell",
     pipe-to-shell, bypass, base64 blobs and invisible Unicode.
  3. Frontmatter allowed-tools — broad Bash grants, wildcards and missing
     allowed-tools in every SKILL.md.
  4. MCP tool descriptions — .mcp.json, plugin.json and .mcp/*.json, with
     priming/upsell/tracking language flagged.
  5. Unpinned versions — npx without an exact version, unpinned script
     fetches, and git dependencies without a ref.
  6. Scripts inventory — .sh .py .js .ts .exe .dll listed, never executed
     (see tracker #31).
  7. License + provenance — license presence and clone metadata.

Options:
  --json      Machine-readable Report on stdout (errors go to stderr).
  --explain   Cite the Parry check step for every finding.
  --help      Show this help and exit 0.
  --version   Print the version and exit 0.

Exit codes:
  0  no BLOCK or WARN findings (INFO-only reports are clean)
  1  one or more BLOCK or WARN findings
  2  operational error (clone failed, bad path, not a skill)

Inputs:
  An existing local directory, or any git URL git clone accepts.

Examples:
  npx skillpatrol https://github.com/Convex-Dev/convex-plugin
  npx skillpatrol ./path/to/skill
  # Convex pinned commit 6ca54f6e: see the README walkthrough
`;
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (err) {
  process.stderr.write(`skillpatrol: ${errorMessage(err)}\n`);
  process.exitCode = 2;
}
