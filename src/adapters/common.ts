import * as path from "node:path";
import { findSecrets, isPlaceholder, looksSecretish, mask, SECRET_KEY_NAME } from "../core/secrets.ts";
import { SHELL_TOOL } from "../core/rules.ts";
import { isObject } from "../util/fsx.ts";
import type { AgentId, AgentScan, ConfigSecret, Locator, Rule, Scope } from "../types.ts";

export interface ScanContext {
  home: string;
  /** project directories to inspect (absolute, deduplicated) */
  projects: string[];
  days: number;
  /** epoch ms; transcripts older than this are ignored */
  since: number;
}

export interface Adapter {
  id: AgentId;
  name: string;
  scan(ctx: ScanContext): AgentScan;
}

export function emptyScan(id: AgentId, name: string): AgentScan {
  return {
    id,
    name,
    detected: false,
    files: [],
    rules: [],
    modes: [],
    secrets: [],
    usage: { available: false, sessions: 0, commands: new Map(), tools: new Map() },
    notes: [],
  };
}

export interface FileRef {
  file: string;
  scope: Scope;
  project?: string;
}

/** Literal secrets in an env / headers map. */
export function scanKeyValues(agent: AgentId, map: unknown, where: string, ref: FileRef): ConfigSecret[] {
  if (!isObject(map)) return [];
  const out: ConfigSecret[] = [];
  for (const [key, value] of Object.entries(map)) {
    if (typeof value !== "string") continue;
    const hits = findSecrets(value);
    if (hits.length) {
      for (const h of hits) out.push({ agent, where: `${where}.${key}`, kind: h.kind, preview: mask(h.value), ...ref });
      continue;
    }
    // "Bearer ${TOKEN}" / "$API_KEY" / "{env:KEY}" reference a secret instead of containing one
    const bare = value.replace(/^\s*(?:bearer|basic|token)\s+/i, "");
    const isReference = /\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\{env:[^}]+\}|\{\{[^}]+\}\}/.test(bare);
    if (SECRET_KEY_NAME.test(key) && !isReference && !isPlaceholder(bare) && looksSecretish(bare)) {
      out.push({ agent, where: `${where}.${key}`, kind: "literal-env-value", preview: mask(value), ...ref });
    }
  }
  return out;
}

/** Literal secrets in a list of command-line args or a URL. */
export function scanStrings(agent: AgentId, values: unknown, where: string, ref: FileRef): ConfigSecret[] {
  const list = Array.isArray(values) ? values : [values];
  const out: ConfigSecret[] = [];
  list.forEach((v, i) => {
    if (typeof v !== "string") return;
    for (const h of findSecrets(v)) out.push({ agent, where: Array.isArray(values) ? `${where}[${i}]` : where, kind: h.kind, preview: mask(h.value), ...ref });
  });
  // `--api-key`, `sk-...` as separate argv items
  if (Array.isArray(values)) {
    values.forEach((v, i) => {
      const next = values[i + 1];
      if (typeof v === "string" && /^--?(?:api-?key|token|password|secret|access-token)$/i.test(v) && typeof next === "string" && !isPlaceholder(next) && looksSecretish(next)) {
        out.push({ agent, where: `${where}[${i + 1}]`, kind: "cli-flag", preview: mask(next), ...ref });
      }
    });
  }
  return out;
}

/** Common MCP server shape: { name: { command, args, env, url, headers } } (Claude, Cursor, Gemini, …). */
export function scanMcpServers(agent: AgentId, servers: unknown, where: string, ref: FileRef, envKey = "env", headersKey = "headers"): ConfigSecret[] {
  if (!isObject(servers)) return [];
  const out: ConfigSecret[] = [];
  for (const [name, cfg] of Object.entries(servers)) {
    if (!isObject(cfg)) continue;
    const base = `${where}.${name}`;
    out.push(...scanKeyValues(agent, cfg[envKey], `${base}.${envKey}`, ref));
    out.push(...scanKeyValues(agent, cfg[headersKey], `${base}.${headersKey}`, ref));
    out.push(...scanStrings(agent, cfg.args, `${base}.args`, ref));
    for (const k of ["url", "httpUrl", "serverUrl", "command"]) out.push(...scanStrings(agent, cfg[k], `${base}.${k}`, ref));
  }
  return out;
}

/** Parse `Tool(spec)` / `Tool` permission strings (Claude Code, Cursor CLI, Gemini). */
export function parseToolRule(raw: string): { tool: string; spec?: string } {
  const m = /^\s*([A-Za-z0-9_.\-]+)\s*(?:\(([\s\S]*)\))?\s*$/.exec(raw);
  if (!m) return { tool: raw.trim() };
  return { tool: m[1], spec: m[2] };
}

/** Legacy `npm run:*` → `npm run *`. */
export function canonicalShell(spec: string): string {
  const s = spec.trim();
  if (s.endsWith(":*")) return s.slice(0, -2).trimEnd() + " *";
  return s;
}

export function makeRule(
  agent: AgentId,
  raw: string,
  decision: Rule["decision"],
  tool: string,
  pattern: string | undefined,
  ref: FileRef,
  locator: Locator,
  editable: boolean,
): Rule {
  return { agent, raw, decision, tool, pattern, file: ref.file, scope: ref.scope, project: ref.project, locator, editable };
}

export function isShell(rule: Rule): boolean {
  return rule.tool === SHELL_TOOL;
}

export function projectRef(project: string, rel: string, scope: Scope): FileRef {
  return { file: path.join(project, rel), scope, project };
}
