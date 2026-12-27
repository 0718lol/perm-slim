/**
 * Codex CLI / Codex desktop
 *   modes:  approval_policy, sandbox_mode, sandbox_workspace_write.network_access
 *           (top level and per [profiles.x]) in ~/.codex/config.toml and <project>/.codex/config.toml;
 *           plus the *effective* policy observed in recent session turn_context records,
 *           which catches desktop/IDE overrides the config file never shows
 *   rules:  prefix_rule(pattern=[...], decision="allow") in ~/.codex/rules/*.rules
 *   MCP:    [mcp_servers.x] env / http_headers / bearer_token / args
 *   usage:  shell / exec_command function calls in ~/.codex/sessions/**\/*.jsonl
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { SHELL_TOOL } from "../core/rules.ts";
import { findSecrets, isPlaceholder, looksSecretish, mask } from "../core/secrets.ts";
import { exists, isObject, listDir, mtimeMs, readText, realpath, walkFiles } from "../util/fsx.ts";
import { parseToml, type TomlTable } from "../util/toml.ts";
import type { AgentScan } from "../types.ts";
import { type Adapter, emptyScan, type FileRef, makeRule, scanKeyValues, scanStrings, type ScanContext } from "./common.ts";

const ID = "codex" as const;

export const codex: Adapter = {
  id: ID,
  name: "Codex",
  scan(ctx) {
    const scan = emptyScan(ID, "Codex");
    const dir = path.join(ctx.home, ".codex");
    scan.detected = exists(dir);

    const refs: FileRef[] = [{ file: path.join(dir, "config.toml"), scope: "user" }];
    for (const p of ctx.projects) refs.push({ file: path.join(p, ".codex", "config.toml"), scope: "project", project: p });
    for (const ref of refs) readConfig(scan, ref);

    for (const f of listDir(path.join(dir, "rules"))) {
      if (f.isFile() && f.name.endsWith(".rules")) readRules(scan, { file: path.join(dir, "rules", f.name), scope: "user" });
    }
    readSessions(scan, path.join(dir, "sessions"), ctx);
    return scan;
  },
};

function readConfig(scan: AgentScan, ref: FileRef) {
  const text = readText(ref.file);
  if (text === undefined) return;
  scan.detected = true;
  scan.files.push(ref.file);
  const t = parseToml(text);
  checkPolicy(scan, t, "", ref);
  if (isObject(t.profiles)) {
    for (const [name, prof] of Object.entries(t.profiles)) if (isObject(prof)) checkPolicy(scan, prof as TomlTable, `profiles.${name}.`, ref);
  }
  if (isObject(t.mcp_servers)) {
    for (const [name, cfg] of Object.entries(t.mcp_servers)) {
      if (!isObject(cfg)) continue;
      const base = `mcp_servers.${name}`;
      scan.secrets.push(...scanKeyValues(ID, cfg.env, `${base}.env`, ref));
      scan.secrets.push(...scanKeyValues(ID, cfg.http_headers, `${base}.http_headers`, ref));
      scan.secrets.push(...scanStrings(ID, cfg.args, `${base}.args`, ref));
      scan.secrets.push(...scanStrings(ID, cfg.url, `${base}.url`, ref));
      const bearer = cfg.bearer_token;
      if (typeof bearer === "string" && !isPlaceholder(bearer) && looksSecretish(bearer)) {
        scan.secrets.push({ agent: ID, where: `${base}.bearer_token`, kind: "bearer-token", preview: mask(bearer), ...ref });
      }
    }
  }
  if (isObject(t.model_providers)) {
    for (const [name, cfg] of Object.entries(t.model_providers)) {
      if (!isObject(cfg)) continue;
      scan.secrets.push(...scanKeyValues(ID, cfg.http_headers, `model_providers.${name}.http_headers`, ref));
      for (const k of ["experimental_bearer_token", "api_key"]) {
        const v = cfg[k];
        if (typeof v === "string" && !isPlaceholder(v) && looksSecretish(v)) scan.secrets.push({ agent: ID, where: `model_providers.${name}.${k}`, kind: "api-key", preview: mask(v), ...ref });
      }
    }
  }
}

function checkPolicy(scan: AgentScan, t: TomlTable, prefix: string, ref: FileRef) {
  const approval = t.approval_policy;
  const sandbox = t.sandbox_mode;
  if (sandbox === "danger-full-access") {
    scan.modes.push({
      agent: ID,
      key: `${prefix}sandbox_mode`,
      value: "danger-full-access",
      ...ref,
      severity: approval === "never" ? "critical" : "high",
      why: approval === "never" ? "no sandbox and no approvals: full YOLO" : "commands run outside the sandbox",
    });
  }
  if (approval === "never" && sandbox !== "danger-full-access") {
    scan.modes.push({ agent: ID, key: `${prefix}approval_policy`, value: "never", ...ref, severity: "medium", why: "the agent never asks; only the sandbox stands between it and your machine" });
  }
  const sww = t.sandbox_workspace_write;
  if (isObject(sww) && sww.network_access === true) {
    scan.modes.push({ agent: ID, key: `${prefix}sandbox_workspace_write.network_access`, value: "true", ...ref, severity: "low", why: "sandboxed commands can reach the network (exfiltration path)" });
  }
}

/** prefix_rule(pattern = ["git", ["status", "log"]], decision = "allow") */
export function readRules(scan: AgentScan, ref: FileRef) {
  const text = readText(ref.file);
  if (text === undefined) return;
  scan.files.push(ref.file);
  const re = /prefix_rule\s*\(([\s\S]*?)\)\s*(?:\n|$)/g;
  for (const m of text.matchAll(re)) {
    const body = m[1];
    const pat = /pattern\s*=\s*(\[[\s\S]*?\])\s*(?:,|$)/.exec(body);
    const dec = /decision\s*=\s*["'](\w+)["']/.exec(body);
    if (!pat) continue;
    const decision = dec?.[1] === "forbidden" || dec?.[1] === "deny" ? "deny" : dec?.[1] === "prompt" ? "ask" : "allow";
    let tokens: unknown;
    try {
      tokens = JSON.parse(pat[1].replace(/'/g, '"').replace(/,\s*]/g, "]"));
    } catch {
      continue;
    }
    if (!Array.isArray(tokens)) continue;
    for (const words of expand(tokens)) {
      const raw = `prefix_rule(${JSON.stringify(words)})`;
      scan.rules.push(makeRule(ID, raw, decision, SHELL_TOOL, `${words.join(" ")} *`, ref, { kind: "none" }, false));
    }
  }
  for (const h of findSecrets(text)) scan.secrets.push({ agent: ID, where: "rules", kind: h.kind, preview: mask(h.value), ...ref });
}

function expand(tokens: unknown[]): string[][] {
  let out: string[][] = [[]];
  for (const t of tokens) {
    const alts = Array.isArray(t) ? t.filter((x): x is string => typeof x === "string") : typeof t === "string" ? [t] : [];
    if (!alts.length) return [];
    out = out.flatMap((prefix) => alts.map((a) => [...prefix, a]));
  }
  return out;
}

function readSessions(scan: AgentScan, dir: string, ctx: ScanContext) {
  if (!exists(dir)) return;
  scan.usage.available = true;
  const files = walkFiles(dir, (f) => f.endsWith(".jsonl") && mtimeMs(f) >= ctx.since, 5);
  const observed = new Map<string, number>();
  let sample = "";
  for (const file of files) {
    scan.usage.sessions++;
    let text: string;
    try {
      text = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    let cwd = "";
    let policySeen = false;
    for (const line of text.split("\n")) {
      if (!policySeen && line.includes('"turn_context"')) {
        try {
          const o = JSON.parse(line);
          if (o?.type === "turn_context" && isObject(o.payload)) {
            const p = o.payload;
            cwd = typeof p.cwd === "string" ? realpath(p.cwd) : cwd;
            const sandbox = isObject(p.sandbox_policy) ? String(p.sandbox_policy.type ?? p.sandbox_policy.mode ?? "") : String(p.sandbox_policy ?? "");
            const key = `${p.approval_policy ?? "?"}|${sandbox}`;
            observed.set(key, (observed.get(key) ?? 0) + 1);
            sample ||= file;
            policySeen = true;
          }
        } catch {
          /* ignore */
        }
        continue;
      }
      if (!line.includes('"function_call"')) continue;
      try {
        const o = JSON.parse(line);
        const p = o?.payload;
        if (!isObject(p) || p.type !== "function_call") continue;
        if (!["shell", "exec_command", "shell_command", "local_shell"].includes(String(p.name))) continue;
        const args = typeof p.arguments === "string" ? JSON.parse(p.arguments) : p.arguments;
        const cmd = Array.isArray(args?.command) ? unwrapShell(args.command) : typeof args?.command === "string" ? args.command : typeof args?.cmd === "string" ? args.cmd : undefined;
        if (cmd) {
          const list = scan.usage.commands.get(cwd) ?? [];
          list.push(cmd);
          scan.usage.commands.set(cwd, list);
        }
      } catch {
        /* ignore */
      }
    }
  }
  for (const [key, count] of observed) {
    const [approval, sandbox] = key.split("|");
    if (sandbox === "danger-full-access" || approval === "never") {
      const full = sandbox === "danger-full-access" && approval === "never";
      scan.modes.push({
        agent: ID,
        key: "observed turn_context",
        value: `approval_policy=${approval}, sandbox=${sandbox} in ${count} recent session(s)`,
        file: sample || dir,
        scope: "user",
        severity: full ? "critical" : sandbox === "danger-full-access" ? "high" : "medium",
        why: full
          ? "sessions really ran with no sandbox and no approvals, whatever config.toml says (desktop/IDE settings or --yolo)"
          : "sessions really ran with reduced protection",
      });
    }
  }
}

/** ["bash","-lc","git status"] → "git status" */
function unwrapShell(argv: unknown[]): string {
  const a = argv.map(String);
  if (a.length >= 3 && /(?:^|\/)(?:ba|z)?sh$|pwsh|powershell/.test(a[0]) && /^-l?c$|^-Command$/i.test(a[1])) return a.slice(2).join(" ");
  return a.join(" ");
}
