import { LICENSE_FILE_PATTERN } from "../patterns";
import { CHECK_NAMES, createFinding, type Finding } from "../report";
import type { ScanTree } from "../walker";

/**
 * Check 7 — license + provenance. License presence is reported as INFO. Clone
 * metadata comes only from `git log -1` inside the temporary clone; local
 * paths skip it. No GitHub API calls exist in v1.
 */
export function checkProvenance(tree: ScanTree): Finding[] {
  const findings: Finding[] = [];

  const license = tree.files.find(
    (file) => !file.path.includes("/") && LICENSE_FILE_PATTERN.test(file.path),
  );

  if (license) {
    findings.push(
      createFinding({
        check: CHECK_NAMES.provenance,
        step: 7,
        severity: "INFO",
        file: license.path,
        line: 0,
        text: license.path,
        message: `license file present: ${license.path}`,
      }),
    );
  } else {
    findings.push(
      createFinding({
        check: CHECK_NAMES.provenance,
        step: 7,
        severity: "INFO",
        file: ".",
        line: 0,
        text: "(none)",
        message: "no license file found at repository root",
      }),
    );
  }

  if (tree.git) {
    findings.push(
      createFinding({
        check: CHECK_NAMES.provenance,
        step: 7,
        severity: "INFO",
        file: ".",
        line: 0,
        text: tree.git.defaultBranch,
        message: `clone default branch: ${tree.git.defaultBranch}`,
      }),
    );
    findings.push(
      createFinding({
        check: CHECK_NAMES.provenance,
        step: 7,
        severity: "INFO",
        file: ".",
        line: 0,
        text: tree.git.lastCommitDate,
        message: `latest commit date: ${tree.git.lastCommitDate}`,
      }),
    );
  }

  return findings;
}
