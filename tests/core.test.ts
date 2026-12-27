import assert from "node:assert/strict";
import { test } from "node:test";
import { covers, generalise, globToRegex, matchesCommand, oneOffReason, shellRisks, splitCommand } from "../src/core/rules.ts";
import { findSecrets, mask, redact } from "../src/core/secrets.ts";
import { parseToml } from "../src/util/toml.ts";
import { parseJsonc } from "../src/util/jsonc.ts";
import type { Rule } from "../src/types.ts";
import { FAKE } from "./helpers.ts";

const rule = (pattern: string | undefined, extra: Partial<Rule> = {}): Rule => ({
  agent: "claude-code",
  raw: pattern === undefined ? "Bash" : `Bash(${pattern})`,
  decision: "allow",
  tool: "shell",
  pattern,
  file: "/x",
  scope: "user",
  locator: { kind: "none" },
  editable: true,
  ...extra,
});

test("secrets: contextual secrets in shell commands", () => {
  const kinds = (s: string) => findSecrets(s).map((h) => h.kind);
  assert.deepEqual(kinds(`PGPASSWORD=${FAKE.pg} psql -U admin`), ["env-assignment"]);
  assert.deepEqual(kinds(`curl -H "Authorization: Bearer ${FAKE.bearer}" https://x`), ["auth-header"]);
  assert.deepEqual(kinds("psql postgres://admin:S3cr3tPass@db:5432/app"), ["url-credentials"]);
  assert.deepEqual(kinds("mysql -u root -pHunter2xyz db"), ["mysql-password"]);
  assert.deepEqual(kinds(`export OPENAI_API_KEY=${FAKE.openai}`), ["openai-key"]);
  assert.deepEqual(kinds(`git clone https://x/${FAKE.github}`), ["github-token"]);
});

test("secrets: placeholders and env references are not secrets", () => {
  assert.equal(findSecrets("PGPASSWORD=$PGPASS psql").length, 0);
  assert.equal(findSecrets("API_KEY=${API_KEY} node x").length, 0);
  assert.equal(findSecrets('curl -H "Authorization: Bearer $TOKEN"').length, 0);
  assert.equal(findSecrets("TOKEN=<your-token>").length, 0);
  assert.equal(findSecrets("risk-assessment-framework-document").length, 0);
  assert.equal(findSecrets("git commit -m 'fix password reset flow'").length, 0);
});

test("config secrets: env references are not literal secrets", async () => {
  const { scanKeyValues } = await import("../src/adapters/common.ts");
  const ref = { file: "/x", scope: "user" as const };
  assert.equal(scanKeyValues("claude-code", { Authorization: "Bearer ${TRIP_TOKEN}" }, "h", ref).length, 0);
  assert.equal(scanKeyValues("claude-code", { API_KEY: "{env:API_KEY}" }, "h", ref).length, 0);
  assert.equal(scanKeyValues("claude-code", { Authorization: "Bearer q8Zr2LmX7vB4nK1wT6pD" }, "h", ref).length, 1);
  assert.equal(scanKeyValues("claude-code", { DB_PASSWORD: "Tr0ub4dor&3x" }, "h", ref).length, 1);
});

test("secrets: mask and redact never reveal the value", () => {
  const m = mask(FAKE.openai);
  assert.ok(!m.includes(FAKE.openai.slice(6)));
  const r = redact(`OPENAI_API_KEY=${FAKE.openai} run`);
  assert.ok(!r.includes(FAKE.openai));
  assert.match(r, /…\(\d+\)/);
});

test("rules: glob semantics", () => {
  assert.ok(matchesCommand("git commit *", "git commit -m x"));
  assert.ok(matchesCommand("git commit *", "git commit"));
  assert.ok(!matchesCommand("ls *", "lsof"));
  assert.ok(matchesCommand(undefined, "anything"));
  assert.ok(globToRegex("npm run *").test("npm run build"));
});

test("rules: coverage", () => {
  assert.ok(covers(rule("python *"), rule("python -m uvicorn app:app")));
  assert.ok(covers(rule("python *"), rule("python -c ' *")));
  assert.ok(covers(rule("git *"), rule("git commit *")));
  assert.ok(!covers(rule("python3 *"), rule("python -c x")));
  assert.ok(!covers(rule("git status"), rule("git status -s")));
  assert.ok(covers(rule(undefined), rule("ls")));
  assert.ok(!covers(rule("git *"), rule("git *")));
});

test("rules: risk classes", () => {
  const cls = (p: string | undefined) => shellRisks(p).map((r) => r.cls).sort();
  assert.deepEqual(cls(undefined), ["allow-everything"]);
  assert.deepEqual(cls("python *"), ["arbitrary-code"]);
  assert.deepEqual(cls("curl *"), ["network-exfil"]);
  assert.deepEqual(cls("git *"), ["destructive"]);
  assert.deepEqual(cls("rm *"), ["destructive"]);
  assert.deepEqual(cls("git status *"), []);
  assert.deepEqual(cls("python -m pytest *"), []);
  assert.deepEqual(cls("npm run *"), []);
  assert.deepEqual(cls("git push --force origin main"), ["destructive"]);
});

test("rules: one-off detection and generalisation", () => {
  assert.equal(oneOffReason("taskkill //PID 27560 //F"), "hard-coded process id");
  assert.equal(oneOffReason("findstr :8000"), "hard-coded port");
  assert.equal(oneOffReason("git commit -m 'feat: virtual office overlap fix + work bubbles *"), "a specific commit message");
  assert.equal(oneOffReason("git status"), undefined);
  assert.equal(generalise("git commit -m 'feat: x'"), "git commit *");
  assert.equal(generalise("python -c 'x'"), undefined, "never suggest a risky rule");
});

test("splitCommand respects quotes", () => {
  assert.deepEqual(splitCommand("ls -la && git status | head; echo 'a && b'"), ["ls -la", "git status", "head", "echo 'a && b'"]);
});

test("toml subset", () => {
  const t = parseToml(
    [
      'approval_policy = "never" # comment',
      "[profiles.fast]",
      "sandbox_mode = 'danger-full-access'",
      '[mcp_servers."my server".env]',
      'TOKEN = "abc"',
      "[mcp_servers.x]",
      "args = [",
      '  "-y",',
      '  "pkg",',
      "]",
      'env = { A = "1", B = true }',
    ].join("\n"),
  );
  assert.equal(t.approval_policy, "never");
  assert.equal((t.profiles as any).fast.sandbox_mode, "danger-full-access");
  assert.equal((t.mcp_servers as any)["my server"].env.TOKEN, "abc");
  assert.deepEqual((t.mcp_servers as any).x.args, ["-y", "pkg"]);
  assert.deepEqual((t.mcp_servers as any).x.env, { A: "1", B: true });
});

test("jsonc", () => {
  assert.deepEqual(parseJsonc('{ // c\n "a": "http://x", /* b */ "b": [1,], }'), { a: "http://x", b: [1] });
});
