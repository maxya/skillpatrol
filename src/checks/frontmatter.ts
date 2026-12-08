import { CHECK_NAMES, createFinding, type Finding } from "../report";
import { isSkillFile } from "../patterns";
import type { ScanTree } from "../walker";

interface Grant {
  value: string;
  line: number;
}

type ParsedFrontmatter =
  | { kind: "none" }
  | { kind: "unterminated" }
  | {
      kind: "ok";
      hasKey: boolean;
      keyLine: number;
      grants: Grant[];
    };

/**
 * Check 3 — frontmatter allowed-tools. Hand-rolled parser for the single key
 * this CLI needs; no YAML dependency. Block lists
 * (`allowed-tools:\n  - Bash`) and inline lists (`allowed-tools: [Bash, Read]`)
 * are both supported.
 */
export function checkFrontmatter(tree: ScanTree): Finding[] {
  const findings: Finding[] = [];

  for (const file of tree.files) {
    if (!isSkillFile(file.path)) continue;
    const text = tree.readText(file.path);
    if (text === null) continue;

    const parsed = parseFrontmatter(text);

    if (parsed.kind === "none") {
      findings.push(
        createFinding({
          check: CHECK_NAMES.frontmatter,
          step: 3,
          severity: "WARN",
          file: file.path,
          line: 0,
          text: "(no frontmatter)",
          message:
            "SKILL.md has no frontmatter, so it declares no tool boundary",
        }),
      );
      continue;
    }

    if (parsed.kind === "unterminated") {
      findings.push(
        createFinding({
          check: CHECK_NAMES.frontmatter,
          step: 3,
          severity: "WARN",
          file: file.path,
          line: 1,
          text: "---",
          message: "frontmatter is not terminated; allowed-tools cannot be verified",
        }),
      );
      continue;
    }

    if (!parsed.hasKey) {
      findings.push(
        createFinding({
          check: CHECK_NAMES.frontmatter,
          step: 3,
          severity: "WARN",
          file: file.path,
          line: 1,
          text: "(allowed-tools missing)",
          message:
            "no allowed-tools key; the skill inherits the agent's full toolset",
        }),
      );
      continue;
    }

    if (parsed.grants.length === 0) {
      findings.push(
        createFinding({
          check: CHECK_NAMES.frontmatter,
          step: 3,
          severity: "WARN",
          file: file.path,
          line: parsed.keyLine,
          text: "allowed-tools",
          message:
            "allowed-tools is empty; the skill inherits the agent's full toolset",
        }),
      );
      continue;
    }

    for (const grant of parsed.grants) {
      if (isBroadBash(grant.value)) {
        findings.push(
          createFinding({
            check: CHECK_NAMES.frontmatter,
            step: 3,
            severity: "WARN",
            file: file.path,
            line: grant.line,
            text: grant.value,
            message:
              "broad Bash grant (bare Bash or Bash(*)); the skill can run any shell command",
          }),
        );
        continue;
      }

      if (grant.value.includes("*")) {
        findings.push(
          createFinding({
            check: CHECK_NAMES.frontmatter,
            step: 3,
            severity: "WARN",
            file: file.path,
            line: grant.line,
            text: grant.value,
            message: `wildcard in allowed-tools grant: ${grant.value}`,
          }),
        );
      }
    }
  }

  return findings;
}

function parseFrontmatter(text: string): ParsedFrontmatter {
  const lines = text.split(/\r?\n/);
  if ((lines[0] ?? "").trim() !== "---") return { kind: "none" };

  let closeIndex = -1;
  for (let index = 1; index < lines.length; index += 1) {
    if ((lines[index] ?? "").trim() === "---") {
      closeIndex = index;
      break;
    }
  }
  if (closeIndex < 0) return { kind: "unterminated" };

  for (let index = 1; index < closeIndex; index += 1) {
    const line = lines[index] ?? "";
    const match = line.match(/^\s*allowed-tools\s*:\s*(.*)$/i);
    if (!match) continue;

    const keyLine = index + 1;
    const inlineValue = (match[1] ?? "").trim();

    if (inlineValue.startsWith("[")) {
      let combined = inlineValue;
      let next = index + 1;
      while (!hasBalancedBrackets(combined) && next < closeIndex) {
        combined += " " + (lines[next] ?? "").trim();
        next += 1;
      }
      return {
        kind: "ok",
        hasKey: true,
        keyLine,
        grants: parseInlineList(combined).map((value) => ({ value, line: keyLine })),
      };
    }

    if (inlineValue.length > 0) {
      return {
        kind: "ok",
        hasKey: true,
        keyLine,
        grants: parseInlineList(inlineValue).map((value) => ({
          value,
          line: keyLine,
        })),
      };
    }

    // Empty value: collect an indented block list such as `  - Bash`.
    const grants: Grant[] = [];
    let next = index + 1;
    while (next < closeIndex) {
      const candidate = lines[next] ?? "";
      const item = candidate.match(/^\s*-\s+(.*)$/);
      if (item) {
        const value = cleanGrant(item[1] ?? "");
        if (value.length > 0) grants.push({ value, line: next + 1 });
        next += 1;
        continue;
      }
      if (candidate.trim() === "" || /^\s+/.test(candidate)) {
        next += 1;
        continue;
      }
      break;
    }

    return { kind: "ok", hasKey: true, keyLine, grants };
  }

  return { kind: "ok", hasKey: false, keyLine: 1, grants: [] };
}

function hasBalancedBrackets(value: string): boolean {
  let depth = 0;
  for (const char of value) {
    if (char === "[") depth += 1;
    else if (char === "]") depth -= 1;
  }
  return depth <= 0;
}

function parseInlineList(value: string): string[] {
  let text = value.trim();
  if (text.startsWith("[")) text = text.slice(1);
  if (text.endsWith("]")) text = text.slice(0, -1);
  text = stripScalarQuotes(text.trim());

  return text
    .split(/[,\n]/)
    .map((part) => cleanGrant(part))
    .filter((part) => part.length > 0);
}

function cleanGrant(value: string): string {
  let text = value.trim();
  if (text.startsWith("-")) text = text.slice(1).trim();
  text = stripQuotes(text);
  // YAML inline comments start after whitespace. This hand parser does not
  // attempt full YAML semantics, but it should not treat a commented grant as
  // a clean one either.
  text = text.replace(/\s+#.*$/, "").trim();
  text = stripQuotes(text);
  text = text.replace(/[,\s]+$/, "");
  return stripQuotes(text);
}

function stripQuotes(text: string): string {
  if (
    text.length >= 2 &&
    ((text.startsWith('"') && text.endsWith('"')) ||
      (text.startsWith("'") && text.endsWith("'")))
  ) {
    return text.slice(1, -1).trim();
  }
  return text;
}

function stripScalarQuotes(text: string): string {
  if (text.length < 2) return text;
  const quote = text[0];
  if (
    (quote === '"' || quote === "'") &&
    text.endsWith(quote) &&
    text.indexOf(quote, 1) === text.length - 1
  ) {
    return text.slice(1, -1).trim();
  }
  return text;
}

function isBroadBash(value: string): boolean {
  const normalized = value.replace(/\s+/g, " ").trim();
  return (
    /^bash$/i.test(normalized) ||
    /^bash\(\s*\)$/i.test(normalized) ||
    /^bash\(\s*\*\s*\)$/i.test(normalized)
  );
}
