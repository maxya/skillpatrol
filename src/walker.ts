import * as fs from "node:fs";
import * as path from "node:path";

/**
 * Files larger than this are counted in the report but not read for text
 * checks. The cap keeps one huge file from stalling a scan. The guide leaves
 * the exact size open; 5 MB is the documented, generous choice.
 */
export const MAX_TEXT_FILE_BYTES = 5 * 1024 * 1024;

/** How many leading bytes are inspected for the binary (NUL-byte) heuristic. */
const BINARY_SNIFF_BYTES = 8192;

export interface ScannedFile {
  /** Path relative to the scanned root, using forward slashes. */
  path: string;
  size: number;
}

export interface GitMetadata {
  defaultBranch: string;
  lastCommitDate: string;
}

export interface ScanTree {
  /** Absolute path of the scanned root. */
  root: string;
  /** Every regular file under the root, excluding `.git`. */
  files: ScannedFile[];
  /** Clone metadata, present only when the input was cloned. */
  git?: GitMetadata;
  /**
   * Read a file as UTF-8 text. Returns null for binary files, files above the
   * size cap, and unreadable paths. Check modules never touch the filesystem
   * directly, so this is the only read surface they get.
   */
  readText(rel: string): string | null;
}

/**
 * Walk `root`, excluding `.git` at every depth. Symlinks are never followed:
 * a skill must not be able to point the scanner outside its own tree.
 */
export function buildTree(root: string, git?: GitMetadata): ScanTree {
  const files: ScannedFile[] = [];
  walk(root, root, files);
  files.sort((a, b) => a.path.localeCompare(b.path));

  return {
    root,
    files,
    ...(git ? { git } : {}),
    readText(rel: string): string | null {
      return readTextFile(root, rel);
    },
  };
}

function walk(root: string, dir: string, out: ScannedFile[]): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (err) {
    throw new Error(`cannot read directory ${dir}: ${errorMessage(err)}`);
  }

  for (const entry of entries) {
    if (entry.name === ".git") continue;

    const abs = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      walk(root, abs, out);
      continue;
    }
    if (!entry.isFile()) continue;

    let stat: fs.Stats;
    try {
      stat = fs.statSync(abs);
    } catch {
      continue;
    }

    out.push({
      path: path.relative(root, abs).split(path.sep).join("/"),
      size: stat.size,
    });
  }
}

function readTextFile(root: string, rel: string): string | null {
  const abs = path.join(root, rel);
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(abs);
  } catch {
    return null;
  }
  if (!stat.isFile() || stat.size > MAX_TEXT_FILE_BYTES) return null;

  let buf: Buffer;
  try {
    buf = fs.readFileSync(abs);
  } catch {
    return null;
  }

  // NUL byte in the first chunk is the classic binary heuristic.
  if (buf.subarray(0, BINARY_SNIFF_BYTES).includes(0)) return null;

  // A leading UTF-8 BOM is an encoding marker, not hidden content. Strip only
  // that leading marker; any U+FEFF elsewhere is still reported by check 2.
  return buf.toString("utf8").replace(/^\uFEFF/, "");
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
