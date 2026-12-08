import * as path from "node:path";
import { SCRIPT_EXTENSIONS } from "../patterns";
import { CHECK_NAMES, createFinding, type Finding } from "../report";
import type { ScanTree } from "../walker";

/**
 * Check 6 — scripts inventory (flag only). Every executable-looking file is
 * listed as INFO with a pointer to tracker #31 for deep inspection. This
 * module never opens, executes or imports a scanned script.
 */
export function checkScripts(tree: ScanTree): Finding[] {
  const findings: Finding[] = [];

  for (const file of tree.files) {
    const extension = path.extname(file.path).toLowerCase();
    if (!SCRIPT_EXTENSIONS.includes(extension)) continue;

    findings.push(
      createFinding({
        check: CHECK_NAMES.scripts,
        step: 6,
        severity: "INFO",
        file: file.path,
        line: 0,
        text: file.path,
        message:
          "script/binary present and never executed by skillpatrol; see tracker #31 for deep inspection",
      }),
    );
  }

  return findings;
}
