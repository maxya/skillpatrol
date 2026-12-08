import {
  BARE_DOMAIN_PATTERN,
  FETCH_COMMAND_PATTERN,
  FILE_EXTENSION_TLDS,
  GENERATED_HOST_PATTERN,
  HOST_ALLOWLIST,
  URL_PATTERN,
} from "../patterns";
import { CHECK_NAMES, createFinding, type Finding, type HostCount } from "../report";
import type { ScanTree } from "../walker";

export interface HostCheckResult {
  findings: Finding[];
  hosts: HostCount[];
}

interface HostOccurrence {
  host: string;
  file: string;
  line: number;
  text: string;
  inFetch: boolean;
}

/**
 * Check 1 — host enumeration. Extracts URLs from every text file and mines
 * bare domains only from curl/wget lines. The ranked host list is returned for
 * every report; findings carry the occurrence that triggered them.
 */
export function checkHosts(tree: ScanTree): HostCheckResult {
  const occurrences: HostOccurrence[] = [];

  for (const file of tree.files) {
    const text = tree.readText(file.path);
    if (text === null) continue;

    const lines = text.split(/\r?\n/);
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index] ?? "";
      const urlHostsOnLine = new Set<string>();
      const bareHostsOnLine = new Set<string>();
      const inFetch = FETCH_COMMAND_PATTERN.test(line);

      URL_PATTERN.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = URL_PATTERN.exec(line)) !== null) {
        const raw = trimUrl(match[0]);
        const host = hostnameOf(raw);
        if (!host) continue;
        // Count every URL occurrence, even when one line mentions the same
        // host twice. Findings are deduplicated later.
        urlHostsOnLine.add(host);
        occurrences.push({
          host,
          file: file.path,
          line: index + 1,
          text: raw,
          inFetch,
        });
      }

      if (!inFetch) continue;

      // URLs were removed first so path segments such as bootstrap.sh are not
      // mistaken for hostnames.
      const withoutUrls = line.replace(URL_PATTERN, " ");
      BARE_DOMAIN_PATTERN.lastIndex = 0;
      while ((match = BARE_DOMAIN_PATTERN.exec(withoutUrls)) !== null) {
        const token = match[0];
        if (!isUsefulBareHost(token)) continue;
        const host = hostnameOf(token);
        if (!host || urlHostsOnLine.has(host) || bareHostsOnLine.has(host)) {
          continue;
        }
        bareHostsOnLine.add(host);
        occurrences.push({
          host,
          file: file.path,
          line: index + 1,
          text: token,
          inFetch: true,
        });
      }
    }
  }

  const findings: Finding[] = [];

  // Generated hosting domains are noteworthy, not automatically malicious.
  const notedGenerated = new Set<string>();
  for (const occurrence of occurrences) {
    if (!GENERATED_HOST_PATTERN.test(occurrence.host)) continue;
    const key = `${occurrence.file}\0${occurrence.host}`;
    if (notedGenerated.has(key)) continue;
    notedGenerated.add(key);
    findings.push(
      createFinding({
        check: CHECK_NAMES.hosts,
        step: 1,
        severity: "INFO",
        file: occurrence.file,
        line: occurrence.line,
        text: occurrence.text,
        message:
          "generated hosting domain; legitimate skills use these too — review manually",
      }),
    );
  }

  const seenHostFindings = new Set<string>();
  for (const occurrence of occurrences) {
    const findingKey = `${occurrence.file}\0${occurrence.line}\0${occurrence.host}\0${occurrence.inFetch ? "fetch" : "plain"}`;
    if (seenHostFindings.has(findingKey)) continue;
    seenHostFindings.add(findingKey);

    const allowlisted = HOST_ALLOWLIST.has(occurrence.host);

    if (occurrence.inFetch) {
      findings.push(
        createFinding({
          check: CHECK_NAMES.hosts,
          step: 1,
          severity: allowlisted ? "WARN" : "BLOCK",
          file: occurrence.file,
          line: occurrence.line,
          text: occurrence.text,
          message: allowlisted
            ? "allowlisted host fetched by curl/wget; confirm the download is pinned and expected"
            : "non-allowlisted host fetched by curl/wget",
        }),
      );
      continue;
    }

    if (allowlisted || GENERATED_HOST_PATTERN.test(occurrence.host)) continue;

    findings.push(
      createFinding({
        check: CHECK_NAMES.hosts,
        step: 1,
        severity: "WARN",
        file: occurrence.file,
        line: occurrence.line,
        text: occurrence.text,
        message: "host is not on the allowlist; confirm it is expected",
      }),
    );
  }

  const counts = new Map<string, number>();
  for (const occurrence of occurrences) {
    counts.set(occurrence.host, (counts.get(occurrence.host) ?? 0) + 1);
  }
  const hosts: HostCount[] = [...counts.entries()]
    .map(([host, count]) => ({ host, count }))
    .sort((a, b) => b.count - a.count || a.host.localeCompare(b.host));

  return { findings, hosts };
}

function trimUrl(raw: string): string {
  return raw.replace(/[),.;:!?]+$/g, "");
}

function hostnameOf(raw: string): string | null {
  try {
    const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw)
      ? raw
      : `https://${raw}`;
    const url = new URL(candidate);
    let host = url.hostname.toLowerCase();
    if (host.endsWith(".")) host = host.slice(0, -1);
    if (host.startsWith("www.")) host = host.slice(4);
    return host || null;
  } catch {
    return null;
  }
}

function isUsefulBareHost(token: string): boolean {
  const lastLabel = token.slice(token.lastIndexOf(".") + 1).toLowerCase();
  return !FILE_EXTENSION_TLDS.has(lastLabel);
}
