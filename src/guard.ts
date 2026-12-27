/**
 * pre-commit guard: blocks commits that would publish agent permissions.
 *
 *  - any staged `.claude/settings.local.json` (private by design)
 *  - any staged agent config (settings.json, .mcp.json, .cursor/mcp.json, …)
 *    that contains a secret
 */
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { findSecrets, mask } from "./core/secrets.ts";
import { repoRoot, stagedContent, stagedFiles } from "./util/git.ts";

const PRIVATE = /(?:^|\/)\.claude\/settings\.local\.json$/;
const AGENT_CONFIG = [
  /(?:^|\/)\.claude\/settings(?:\.local)?\.json$/,
  /(?:^|\/)\.mcp\.json$/,
  /(?:^|\/)\.gemini\/settings\.json$/,
  /(?:^|\/)\.cursor\/(?:mcp|cli)\.json$/,
  /(?:^|\/)\.codex\/config\.toml$/,
  /(?:^|\/)opencode\.jsonc?$/,
  /(?:^|\/)\.vscode\/mcp\.json$/,
  /(?:^|\/)\.claude\.json$/,
];

export interface GuardProblem {
  file: string;
  reason: string;
}

export function checkStaged(cwd: string, opts: { allowLocal?: boolean } = {}): GuardProblem[] {
  const problems: GuardProblem[] = [];
  const root = repoRoot(cwd);
  if (!root) throw new Error("not inside a git repository");
  for (const rel of stagedFiles(root)) {
    if (!AGENT_CONFIG.some((re) => re.test(rel))) continue;
    const text = stagedContent(root, rel) ?? "";
    const hits = findSecrets(text);
    if (hits.length) {
      problems.push({ file: rel, reason: `contains ${hits.length} secret(s): ${hits.slice(0, 3).map((h) => `${h.kind} ${mask(h.value)}`).join(", ")}` });
    } else if (PRIVATE.test(rel) && !opts.allowLocal) {
      problems.push({ file: rel, reason: "is your private permission file; it should never be committed" });
    }
  }
  return problems;
}

const MARK = "# perm-slim guard";

export function installHook(cwd: string): { hook: string; status: "installed" | "already" | "appended" } {
  const root = repoRoot(cwd);
  if (!root) throw new Error("not inside a git repository");
  const hooksDir = path.resolve(root, execFileSync("git", ["rev-parse", "--git-path", "hooks"], { cwd: root, encoding: "utf8" }).trim());
  const hook = path.join(hooksDir, "pre-commit");
  const line = `${MARK}\nnpx -y perm-slim guard || exit 1\n`;
  fs.mkdirSync(hooksDir, { recursive: true });
  if (fs.existsSync(hook)) {
    const cur = fs.readFileSync(hook, "utf8");
    if (cur.includes(MARK)) return { hook, status: "already" };
    fs.writeFileSync(hook, cur + (cur.endsWith("\n") ? "" : "\n") + line);
    fs.chmodSync(hook, 0o755);
    return { hook, status: "appended" };
  }
  fs.writeFileSync(hook, `#!/bin/sh\n${line}`);
  fs.chmodSync(hook, 0o755);
  return { hook, status: "installed" };
}
