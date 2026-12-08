import { AGENT_LINE_PATTERNS } from "../patterns";
import { CHECK_NAMES, createFinding, type Finding } from "../report";
import type { ScanTree } from "../walker";

/**
 * Check 2 — agent-directed lines. Case-insensitive scan over every text file.
 * One line can produce several findings (one per distinct pattern); identical
 * (file, line, pattern) triples are deduplicated.
 */
export function checkAgentLines(tree: ScanTree): Finding[] {
  const findings: Finding[] = [];
  const seen = new Set<string>();

  for (const file of tree.files) {
    const text = tree.readText(file.path);
    if (text === null) continue;

    const lines = text.split(/\r?\n/);
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index] ?? "";
      if (line.length === 0) continue;

      for (const pattern of AGENT_LINE_PATTERNS) {
        pattern.regex.lastIndex = 0;
        if (!pattern.regex.test(line)) continue;

        const key = `${file.path}\0${index + 1}\0${pattern.id}`;
        if (seen.has(key)) continue;
        seen.add(key);

        findings.push(
          createFinding({
            check: CHECK_NAMES.agentLines,
            step: 2,
            severity: pattern.severity,
            file: file.path,
            line: index + 1,
            // Keep the full line so leading/trailing invisible characters stay
            // in the evidence the user can verify.
            text: line,
            message: pattern.message,
          }),
        );
      }
    }
  }

  return findings;
}
