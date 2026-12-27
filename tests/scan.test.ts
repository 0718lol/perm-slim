import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { test } from "node:test";
import { overallScore, runChecks } from "../src/core/checks.ts";
import { collect } from "../src/core/collect.ts";
import { toJson } from "../src/core/report.ts";
import { applyFix, listBackups, planFix, restore } from "../src/fix.ts";
import { checkStaged, installHook } from "../src/guard.ts";
import { parseArgs } from "../src/cli.ts";
import { FAKE, makeHome, tmp, write } from "./helpers.ts";

function scanHome() {
  const { home, proj } = makeHome();
  process.env.PERM_SLIM_HOME = home;
  // cwd is the realpath (macOS /private/var) while ~/.claude.json stores /var: must dedupe
  const { scans, projects } = collect({ days: 30, cwd: fs.realpathSync(proj) });
  const findings = runChecks(scans, { minCommands: 1, ignoreStateOf: () => "not-ignored" });
  return { home, proj, scans, projects, findings };
}

const by = (findings: ReturnType<typeof runChecks>, check: string, agent?: string) =>
  findings.filter((f) => f.check === check && (!agent || f.agent === agent));

test("scan: projects are discovered from ~/.claude.json and the Codex trust list", () => {
  const { projects, proj } = scanHome();
  assert.deepEqual(projects, [fs.realpathSync(proj)]);
});

test("scan: Claude Code findings", () => {
  const { findings } = scanHome();
  const secret = by(findings, "secret-in-rule", "claude-code");
  assert.equal(secret.length, 2);
  assert.ok(secret.every((f) => f.severity === "critical" && f.fixable));
  assert.equal(by(findings, "duplicate", "claude-code")[0].subject, "Bash(git status)");
  assert.equal(by(findings, "redundant", "claude-code")[0].subject, "Bash(npm run build)");
  assert.equal(by(findings, "one-off", "claude-code")[0].subject, "Bash(kill 48213)");
  assert.equal(by(findings, "arbitrary-code", "claude-code")[0].subject, "Bash(python *)");
  assert.deepEqual(by(findings, "unused", "claude-code").map((f) => f.subject).sort(), ["Bash(make deploy)", "Bash(python *)"]);
  assert.equal(by(findings, "local-settings-not-ignored").length, 1);
  assert.equal(by(findings, "local-settings-not-ignored")[0].severity, "critical", "not ignored + contains secrets");
  assert.ok(by(findings, "secret-in-config", "claude-code").some((f) => f.subject.startsWith("mcpServers.github.env.GITHUB_TOKEN")));
});

test("scan: Codex, Gemini, Cursor, opencode findings", () => {
  const { findings } = scanHome();
  assert.ok(by(findings, "yolo-mode", "codex").some((f) => f.severity === "critical"));
  assert.ok(by(findings, "secret-in-config", "codex").some((f) => f.subject.includes("SEARCH_API_KEY")));
  assert.ok(by(findings, "destructive", "codex").some((f) => f.subject.includes("push")));
  assert.ok(by(findings, "yolo-mode", "gemini-cli").some((f) => f.subject.includes("yolo")));
  assert.ok(by(findings, "yolo-mode", "gemini-cli").some((f) => f.subject.includes("trust")));
  assert.ok(by(findings, "destructive", "gemini-cli").some((f) => f.subject === "run_shell_command(git)"));
  assert.ok(by(findings, "destructive", "cursor").some((f) => f.subject === "Shell(rm)"));
  assert.ok(by(findings, "allow-everything", "opencode").length === 1);
});

test("scan: no raw secret ever reaches the report", () => {
  const { scans, findings } = scanHome();
  const s = overallScore(scans, findings);
  const json = toJson({ version: "t", generatedAt: "", days: 30, agents: scans, findings, score: s.score, grade: s.grade, ruleCount: 0 });
  for (const v of Object.values(FAKE)) assert.ok(!json.includes(v), `leaked ${v.slice(0, 4)}`);
  assert.ok(s.score < 50, "critical findings cap the score");
});

test("fix: removes secret, duplicate, redundant and one-off rules; restore undoes it", () => {
  const { proj, findings } = scanHome();
  const file = path.join(proj, ".claude", "settings.local.json");
  const before = fs.readFileSync(file, "utf8");
  const plan = planFix(findings);
  const res = applyFix(plan);
  assert.equal(res.removed, 5);
  const after = JSON.parse(fs.readFileSync(file, "utf8")).permissions.allow;
  assert.deepEqual(after, ["Bash(python *)", "Bash(make deploy)", "Bash(ls -la)"]);
  assert.match(fs.readFileSync(path.join(proj, ".gitignore"), "utf8"), /^\.claude\/settings\.local\.json$/m);
  // opencode jsonc is report-only, untouched
  assert.equal(listBackups().length, 1);
  restore();
  assert.equal(fs.readFileSync(file, "utf8"), before);
  assert.ok(!fs.existsSync(path.join(proj, ".gitignore")), "created .gitignore is removed again");
  assert.equal(listBackups().length, 0);
});

test("fix: --include-unused also removes never-used rules", () => {
  const { proj, findings } = scanHome();
  applyFix(planFix(findings, { includeUnused: true }));
  const after = JSON.parse(fs.readFileSync(path.join(proj, ".claude", "settings.local.json"), "utf8")).permissions.allow;
  assert.deepEqual(after, ["Bash(ls -la)"]);
});

test("fix: never removes a rule that moved since the scan", () => {
  const { proj, findings } = scanHome();
  const file = path.join(proj, ".claude", "settings.local.json");
  const j = JSON.parse(fs.readFileSync(file, "utf8"));
  j.permissions.allow.unshift("Bash(echo new)");
  write(file, j);
  const res = applyFix(planFix(findings));
  assert.equal(res.removed, 0);
  assert.ok(res.skipped.length > 0);
});

test("guard: blocks staged settings.local.json and configs with secrets", () => {
  const repo = tmp("perm-slim-repo-");
  const git = (...a: string[]) => execFileSync("git", a, { cwd: repo, stdio: "ignore" });
  git("init", "-q");
  write(path.join(repo, ".claude", "settings.local.json"), { permissions: { allow: ["Bash(ls)"] } });
  write(path.join(repo, ".mcp.json"), { mcpServers: { gh: { env: { GITHUB_TOKEN: FAKE.github } } } });
  write(path.join(repo, "README.md"), "hi");
  git("add", "-A");
  const problems = checkStaged(repo);
  assert.deepEqual(problems.map((p) => p.file).sort(), [".claude/settings.local.json", ".mcp.json"]);
  assert.ok(problems.every((p) => !p.reason.includes(FAKE.github)));
  assert.equal(checkStaged(repo, { allowLocal: true }).length, 1);
  assert.equal(installHook(repo).status, "installed");
  assert.equal(installHook(repo).status, "already");
});

test("cli: argument parsing", () => {
  assert.equal(parseArgs([]).command, "scan");
  assert.equal(parseArgs(["fix", "--apply"]).apply, true);
  assert.equal(parseArgs(["restore", "2026"]).arg, "2026");
  assert.deepEqual(parseArgs(["--agent", "codex,cursor"]).agents, ["codex", "cursor"]);
  assert.throws(() => parseArgs(["--agent", "nope"]));
  assert.throws(() => parseArgs(["--days", "0"]));
  assert.throws(() => parseArgs(["scan", "fix"]));
});
