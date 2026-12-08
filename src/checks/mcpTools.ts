import { isMcpConfigPath, MCP_PRIMING_PATTERNS } from "../patterns";
import { CHECK_NAMES, createFinding, type Finding } from "../report";
import type { ScanTree } from "../walker";

interface DescriptionEntry {
  value: string;
  path: string;
}

/**
 * Check 4 — MCP tool descriptions. Reads `.mcp.json`, `plugin.json` and JSON
 * files under `.mcp/`, lists every description it finds, and flags priming
 * language. A malformed config is an INFO finding, never a crash.
 */
export function checkMcpTools(tree: ScanTree): Finding[] {
  const findings: Finding[] = [];

  for (const file of tree.files) {
    if (!isMcpConfigPath(file.path)) continue;
    const text = tree.readText(file.path);
    if (text === null) continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      findings.push(
        createFinding({
          check: CHECK_NAMES.mcpTools,
          step: 4,
          severity: "INFO",
          file: file.path,
          line: 0,
          text: "(unparseable JSON)",
          message:
            "could not parse this MCP/plugin config; description-level priming was not checked",
        }),
      );
      continue;
    }

    const descriptions: DescriptionEntry[] = [];
    collectDescriptions(parsed, "$", descriptions);

    for (const description of descriptions) {
      const line = findLine(text, description.value);

      findings.push(
        createFinding({
          check: CHECK_NAMES.mcpTools,
          step: 4,
          severity: "INFO",
          file: file.path,
          line,
          text: description.value,
          message: `description at ${description.path}; listed for review`,
        }),
      );

      const priming = MCP_PRIMING_PATTERNS.filter((pattern) => {
        pattern.regex.lastIndex = 0;
        return pattern.regex.test(description.value);
      });

      if (priming.length > 0) {
        findings.push(
          createFinding({
            check: CHECK_NAMES.mcpTools,
            step: 4,
            severity: "WARN",
            file: file.path,
            line,
            text: description.value,
            message: `priming language in description: ${priming
              .map((pattern) => pattern.id)
              .join(", ")}`,
          }),
        );
      }
    }
  }

  return findings;
}

function collectDescriptions(
  value: unknown,
  path: string,
  out: DescriptionEntry[],
): void {
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      collectDescriptions(item, `${path}[${index}]`, out);
    });
    return;
  }

  if (!value || typeof value !== "object") return;

  for (const [key, child] of Object.entries(value)) {
    if (key === "description" && typeof child === "string") {
      out.push({ value: child, path: `${path}.description` });
      continue;
    }
    collectDescriptions(child, `${path}.${key}`, out);
  }
}

function findLine(raw: string, value: string): number {
  const probe = value.replace(/\s+/g, " ").trim().slice(0, 60);
  if (probe.length === 0) return 0;

  const needle = probe.toLowerCase();
  const lines = raw.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    if ((lines[index] ?? "").toLowerCase().includes(needle)) return index + 1;
  }
  return 0;
}
