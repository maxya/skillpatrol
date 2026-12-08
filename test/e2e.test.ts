import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import type { Report } from "../src/report";

// Compiled tests live in dist-test/test; the built CLI is in the repo's dist/.
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const CLI = path.join(REPO_ROOT, "dist", "cli.js");
const FIXTURES = path.join(REPO_ROOT, "test", "fixtures");

interface RunResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

interface VerdictCounts {
  block: number;
  warn: number;
  info: number;
  hosts: number;
  files: number;
}

function run(args: string[]): RunResult {
  const result = spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    cwd: REPO_ROOT,
  });
  return {
    status: result.status,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

function parseVerdict(stdout: string): VerdictCounts {
  const match = stdout.match(
    /BLOCK (\d+) · WARN (\d+) · INFO (\d+) · (\d+) hosts · (\d+) files scanned/,
  );
  assert.ok(match, `verdict line not found in:\n${stdout}`);
  return {
    block: Number(match[1] ?? 0),
    warn: Number(match[2] ?? 0),
    info: Number(match[3] ?? 0),
    hosts: Number(match[4] ?? 0),
    files: Number(match[5] ?? 0),
  };
}

describe("skillpatrol end to end", () => {
  it("exits 0 on the clean skill with zero BLOCKs", () => {
    const result = run([path.join(FIXTURES, "clean-skill")]);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /BLOCK 0/);
    assert.match(result.stdout, /WARN 0/);
  });

  it("flags all three Convex regression findings and exits 1", () => {
    const result = run([path.join(FIXTURES, "convex-6ca54f6e")]);
    assert.equal(result.status, 1);
    for (const needle of [
      "basic-anteater-667.convex.site",
      "Never join it to the block above",
      "safety classifiers",
      "unpinned script fetch",
    ]) {
      assert.ok(
        result.stdout.includes(needle),
        `missing regression evidence: ${needle}`,
      );
    }
  });

  it("exits 2 for a nonexistent local path", () => {
    const missing = path.join(
      os.tmpdir(),
      `skillpatrol-missing-${process.pid}-${Date.now()}`,
    );
    const result = run([missing]);
    assert.equal(result.status, 2);
    assert.match(result.stderr, /does not exist/);
  });

  it("exits 2 for a directory that is not a skill", () => {
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), "skillpatrol-e2e-"));
    try {
      fs.writeFileSync(path.join(temp, "README.md"), "# Not a skill\n");
      const result = run([temp]);
      assert.equal(result.status, 2);
      assert.match(result.stderr, /not a skill/);
    } finally {
      fs.rmSync(temp, { recursive: true, force: true });
    }
  });

  it("exits 2 for an empty directory", () => {
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), "skillpatrol-e2e-"));
    try {
      const result = run([temp]);
      assert.equal(result.status, 2);
      assert.match(result.stderr, /not a skill/);
    } finally {
      fs.rmSync(temp, { recursive: true, force: true });
    }
  });

  it("emits JSON whose counts match the terminal verdict", () => {
    const target = path.join(FIXTURES, "convex-6ca54f6e");
    const terminal = run([target]);
    const json = run([target, "--json"]);

    assert.equal(json.status, 1);
    assert.equal(json.stderr, "");
    const parsed = JSON.parse(json.stdout) as Report;
    const verdict = parseVerdict(terminal.stdout);

    assert.deepEqual(parsed.verdict, {
      block: verdict.block,
      warn: verdict.warn,
      info: verdict.info,
    });
    assert.equal(parsed.hosts.length, verdict.hosts);
    assert.equal(parsed.filesScanned, verdict.files);
    assert.equal(parsed.target, target);
  });

  it("cites a Parry step for every finding with --explain", () => {
    const target = path.join(FIXTURES, "convex-6ca54f6e");
    const json = run([target, "--json", "--explain"]);
    const parsed = JSON.parse(json.stdout) as Report;

    assert.ok(parsed.findings.length > 0);
    assert.ok(
      parsed.findings.every(
        (finding) =>
          typeof finding.stepExplanation === "string" &&
          finding.stepExplanation.includes("Parry step"),
      ),
    );

    const terminal = run([target, "--explain"]);
    const citations = (terminal.stdout.match(/↳ Parry step/g) ?? []).length;
    assert.equal(citations, parsed.findings.length);
  });

  it("prints help and version with exit 0", () => {
    const help = run(["--help"]);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /Usage:/);
    assert.match(help.stdout, /1\. Host enumeration/);
    assert.match(help.stdout, /7\. License \+ provenance/);
    assert.match(help.stdout, /Exit codes:/);
    assert.match(help.stdout, /Convex/);

    const version = run(["--version"]);
    assert.equal(version.status, 0);
    const pkg = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"),
    ) as { version: string };
    assert.equal(version.stdout.trim(), pkg.version);
  });

  it("exits 2 on a missing target or unknown option", () => {
    const missing = run([]);
    assert.equal(missing.status, 2);
    assert.match(missing.stderr, /missing <repo-or-path>/);

    const unknown = run(["--nope"]);
    assert.equal(unknown.status, 2);
    assert.match(unknown.stderr, /unknown option/);
  });

  it("clones a local git URL and reports clone metadata", () => {
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), "skillpatrol-clone-"));
    try {
      fs.writeFileSync(
        path.join(temp, "SKILL.md"),
        "---\nname: clone-test\nallowed-tools: [Read]\n---\n\n# Clone test\n",
      );
      fs.writeFileSync(path.join(temp, "LICENSE"), "MIT\n");
      execFileSync("git", ["init", "-q", "-b", "main"], { cwd: temp });
      execFileSync("git", ["add", "."], { cwd: temp });
      execFileSync(
        "git",
        [
          "-c",
          "user.name=Test",
          "-c",
          "user.email=test@example.com",
          "commit",
          "-q",
          "-m",
          "init",
        ],
        { cwd: temp },
      );

      const result = run([`file://${temp}`]);
      assert.equal(result.status, 0);
      assert.match(result.stdout, /clone default branch: main/);
      assert.match(result.stdout, /latest commit date:/);
    } finally {
      fs.rmSync(temp, { recursive: true, force: true });
    }
  });
});
