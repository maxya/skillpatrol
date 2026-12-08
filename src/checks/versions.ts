import {
  COMMIT_REF_QUERY_PATTERN,
  COMMIT_SHA_IN_URL_PATTERN,
  EXACT_VERSION_PATTERN,
  FETCH_COMMAND_PATTERN,
  GIT_DEP_PATTERN,
  HASH_FRAGMENT_PATTERN,
  HASH_QUERY_PATTERN,
  MOVING_GIT_REFS,
  NPX_STOPWORDS,
  NPX_WORD_PATTERN,
  PACKAGE_NAME_PATTERN,
  SCRIPT_URL_PATTERN,
  URL_PATTERN,
} from "../patterns";
import { CHECK_NAMES, createFinding, type Finding } from "../report";
import type { ScanTree } from "../walker";

const DEPENDENCY_SECTIONS = [
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "peerDependencies",
];

/**
 * Check 5 — unpinned versions. Three rules:
 *  - `npx <pkg>` without an exact @version (a range or @latest is WARN too);
 *  - curl/wget script fetches without a commit SHA or content hash;
 *  - package.json git dependencies without an immutable ref.
 */
export function checkVersions(tree: ScanTree): Finding[] {
  const findings: Finding[] = [];
  const seen = new Set<string>();

  for (const file of tree.files) {
    const text = tree.readText(file.path);
    if (text === null) continue;
    const lines = text.split(/\r?\n/);

    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index] ?? "";
      if (line.length === 0) continue;
      const lineNumber = index + 1;

      for (const match of line.matchAll(NPX_WORD_PATTERN)) {
        const start = (match.index ?? 0) + match[0].length;
        const token = firstPackageToken(line.slice(start));
        if (!token) continue;
        const parsed = splitPackageVersion(token);
        if (!parsed) continue;

        const key = `${file.path}\0${lineNumber}\0npx\0${parsed.name}@${parsed.version ?? ""}`;
        if (seen.has(key)) continue;
        seen.add(key);

        if (parsed.version === undefined) {
          findings.push(
            createFinding({
              check: CHECK_NAMES.versions,
              step: 5,
              severity: "WARN",
              file: file.path,
              line: lineNumber,
              text: line.trim(),
              message: `npx ${parsed.name} without an @version pin`,
            }),
          );
        } else if (!EXACT_VERSION_PATTERN.test(parsed.version)) {
          findings.push(
            createFinding({
              check: CHECK_NAMES.versions,
              step: 5,
              severity: "WARN",
              file: file.path,
              line: lineNumber,
              text: line.trim(),
              message: `npx ${parsed.name}@${parsed.version} is a range or moving tag, not an exact version`,
            }),
          );
        }
      }

      if (!FETCH_COMMAND_PATTERN.test(line)) continue;

      URL_PATTERN.lastIndex = 0;
      let urlMatch: RegExpExecArray | null;
      while ((urlMatch = URL_PATTERN.exec(line)) !== null) {
        const url = trimUrl(urlMatch[0]);
        if (!SCRIPT_URL_PATTERN.test(url) || isPinnedUrl(url)) continue;

        const key = `${file.path}\0${lineNumber}\0unpinned-fetch\0${url}`;
        if (seen.has(key)) continue;
        seen.add(key);

        findings.push(
          createFinding({
            check: CHECK_NAMES.versions,
            step: 5,
            severity: "BLOCK",
            file: file.path,
            line: lineNumber,
            text: line.trim(),
            message:
              "unpinned script fetch: no commit SHA or content hash in the URL",
          }),
        );
      }
    }
  }

  findings.push(...checkPackageJsonDependencies(tree, seen));
  return findings;
}

function firstPackageToken(rest: string): string | null {
  const tokens = rest.trimStart().split(/\s+/);
  for (const raw of tokens) {
    let token = raw.trim();
    if (token.length === 0) continue;
    token = token.replace(/^[("'`\[]+/, "").replace(/[)"'`,;\]\.]+$/, "");
    if (token.length === 0) continue;
    if (token.startsWith("--package=")) {
      return token.slice("--package=".length) || null;
    }
    if (token.startsWith("-")) continue;
    if (token === "npx") continue;
    return token;
  }
  return null;
}

function splitPackageVersion(
  token: string,
): { name: string; version?: string } | null {
  let name = token;
  let version: string | undefined;

  if (token.startsWith("@")) {
    const slash = token.indexOf("/");
    if (slash < 0) return null;
    const at = token.indexOf("@", 1);
    if (at > slash) {
      name = token.slice(0, at);
      version = token.slice(at + 1);
    }
  } else {
    const at = token.indexOf("@");
    if (at > 0) {
      name = token.slice(0, at);
      version = token.slice(at + 1);
    }
  }

  if (!PACKAGE_NAME_PATTERN.test(name)) return null;
  if (NPX_STOPWORDS.has(name.toLowerCase())) return null;
  if (version !== undefined && version.length === 0) version = undefined;
  return { name, version };
}

function checkPackageJsonDependencies(
  tree: ScanTree,
  seen: Set<string>,
): Finding[] {
  const findings: Finding[] = [];

  for (const file of tree.files) {
    if (file.path.slice(file.path.lastIndexOf("/") + 1) !== "package.json") {
      continue;
    }
    const text = tree.readText(file.path);
    if (text === null) continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      findings.push(
        createFinding({
          check: CHECK_NAMES.versions,
          step: 5,
          severity: "INFO",
          file: file.path,
          line: 0,
          text: "(unparseable JSON)",
          message:
            "could not parse package.json; git dependency refs were not checked",
        }),
      );
      continue;
    }

    if (!parsed || typeof parsed !== "object") continue;

    for (const section of DEPENDENCY_SECTIONS) {
      const deps = (parsed as Record<string, unknown>)[section];
      if (!deps || typeof deps !== "object" || Array.isArray(deps)) continue;

      for (const [name, value] of Object.entries(deps)) {
        if (typeof value !== "string") continue;
        if (!GIT_DEP_PATTERN.test(value)) continue;

        const hashIndex = value.indexOf("#");
        const ref = hashIndex >= 0 ? value.slice(hashIndex + 1).trim() : "";
        const key = `${file.path}\0${name}\0${value}`;
        if (seen.has(key)) continue;
        seen.add(key);

        const line = findLine(text, value, name);
        if (ref.length === 0) {
          findings.push(
            createFinding({
              check: CHECK_NAMES.versions,
              step: 5,
              severity: "WARN",
              file: file.path,
              line,
              text: `${name}: ${value}`,
              message: `git dependency ${name} has no ref; pin a commit or tag`,
            }),
          );
        } else if (ref.startsWith("semver:")) {
          findings.push(
            createFinding({
              check: CHECK_NAMES.versions,
              step: 5,
              severity: "WARN",
              file: file.path,
              line,
              text: `${name}: ${value}`,
              message: `git dependency ${name} uses a semver range; pin a commit or tag`,
            }),
          );
        } else if (MOVING_GIT_REFS.has(ref.toLowerCase())) {
          findings.push(
            createFinding({
              check: CHECK_NAMES.versions,
              step: 5,
              severity: "WARN",
              file: file.path,
              line,
              text: `${name}: ${value}`,
              message: `git dependency ${name} uses moving ref "${ref}"; pin a commit or tag`,
            }),
          );
        }
      }
    }
  }

  return findings;
}

function isPinnedUrl(url: string): boolean {
  return (
    COMMIT_SHA_IN_URL_PATTERN.test(url) ||
    HASH_QUERY_PATTERN.test(url) ||
    COMMIT_REF_QUERY_PATTERN.test(url) ||
    HASH_FRAGMENT_PATTERN.test(url)
  );
}

function trimUrl(raw: string): string {
  return raw.replace(/[),.;:!?]+$/g, "");
}

function findLine(raw: string, value: string, name: string): number {
  const lines = raw.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] ?? "";
    if (line.includes(value) || line.includes(`"${name}"`)) return index + 1;
  }
  return 0;
}
