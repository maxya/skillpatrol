import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { GitMetadata } from "./walker";

const GIT_TIMEOUT_MS = 120_000;

export interface AcquiredTarget {
  /** Repo URL or local path exactly as given on the command line. */
  target: string;
  /** Absolute path of the tree to scan. */
  root: string;
  /** Present only for cloned inputs. */
  git?: GitMetadata;
  /** Idempotent; removes the temporary clone, if any. */
  cleanup(): void;
}

/**
 * Resolve the input into a local tree.
 *
 * Disambiguation (the guide leaves the exact rule open): an existing directory
 * is read in place; a missing path is only treated as a git URL when it looks
 * like one (scheme URL or scp-style `user@host:path`). A missing local path is
 * therefore an operational error, never a surprising clone attempt.
 */
export function acquireTarget(input: string): AcquiredTarget {
  const resolved = path.resolve(input);
  let stat: fs.Stats | undefined;
  try {
    stat = fs.statSync(resolved);
  } catch {
    stat = undefined;
  }

  if (stat) {
    if (!stat.isDirectory()) {
      throw new Error(`not a directory: ${input}`);
    }
    return {
      target: input,
      root: resolved,
      cleanup() {
        // Local paths are read in place and never removed.
      },
    };
  }

  if (!looksLikeGitUrl(input)) {
    throw new Error(
      `path does not exist and does not look like a git URL: ${input}`,
    );
  }

  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "skillpatrol-"));
  let cleaned = false;
  const cleanup = (): void => {
    if (cleaned) return;
    cleaned = true;
    try {
      fs.rmSync(tempRoot, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup; the OS temp directory remains the fallback.
    }
  };

  // Clean up even if the process exits before main() reaches its finally block.
  process.once("exit", cleanup);

  try {
    execFileSync("git", ["clone", "--depth", "1", input, tempRoot], {
      stdio: ["ignore", "ignore", "pipe"],
      encoding: "utf8",
      timeout: GIT_TIMEOUT_MS,
      env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
    });
  } catch (err) {
    cleanup();
    process.removeListener("exit", cleanup);
    throw new Error(`git clone failed for ${input}: ${gitErrorMessage(err)}`);
  }

  return {
    target: input,
    root: tempRoot,
    git: readGitMetadata(tempRoot),
    cleanup,
  };
}

function looksLikeGitUrl(input: string): boolean {
  if (/^(?:https?|git|ssh|file):\/\//i.test(input)) return true;
  // scp-style remote, e.g. git@github.com:owner/repo.git
  return /^[^@\s]+@[^:\s]+:.+$/.test(input);
}

function readGitMetadata(root: string): GitMetadata | undefined {
  let defaultBranch = "";
  let lastCommitDate = "";

  try {
    defaultBranch = execFileSync(
      "git",
      ["-C", root, "rev-parse", "--abbrev-ref", "HEAD"],
      gitReadOptions(),
    ).trim();
  } catch {
    // Metadata is reporting only; a failure must not fail the scan.
  }

  try {
    lastCommitDate = execFileSync(
      "git",
      ["-C", root, "log", "-1", "--format=%cI"],
      gitReadOptions(),
    ).trim();
  } catch {
    // Same as above.
  }

  if (!defaultBranch && !lastCommitDate) return undefined;
  return {
    defaultBranch: defaultBranch || "(unknown)",
    lastCommitDate: lastCommitDate || "(unknown)",
  };
}

function gitReadOptions(): {
  encoding: "utf8";
  stdio: ["ignore", "pipe", "pipe"];
  timeout: number;
  env: NodeJS.ProcessEnv;
} {
  return {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 15_000,
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
  };
}

function gitErrorMessage(err: unknown): string {
  if (err && typeof err === "object") {
    const candidate = err as { stderr?: unknown; message?: string };
    const stderr =
      typeof candidate.stderr === "string"
        ? candidate.stderr.trim()
        : Buffer.isBuffer(candidate.stderr)
          ? candidate.stderr.toString("utf8").trim()
          : "";
    if (stderr) return stderr.split("\n").slice(-3).join(" ");
    if (candidate.message) return candidate.message;
  }
  return String(err);
}
