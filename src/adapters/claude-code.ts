/**
 * Claude Code
 *   rules:  permissions.allow / ask / deny in ~/.claude/settings(.local).json,
 *           <project>/.claude/settings.json (shared) and settings.local.json (private)
 *   modes:  permissions.defaultMode = bypassPermissions, skipDangerousModePermissionPrompt,
 *           enableAllProjectMcpServers
 *   MCP:    ~/.claude.json (mcpServers + projects[path].mcpServers), <project>/.mcp.json
 *   usage:  ~/.claude/projects/<slug>/<session>.jsonl tool_use blocks
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { SHELL_TOOL } from "../core/rules.ts";
import { findSecrets, mask } from "../core/secrets.ts";
import { exists, isObject, listDir, mtimeMs, readJson, realpath } from "../util/fsx.ts";
import type { AgentScan, Rule } from "../types.ts";
import {
  type Adapter,
  canonicalShell,
  emptyScan,
  type FileRef,
  makeRule,
  parseToolRule,
  scanKeyValues,
  scanMcpServers,
  type ScanContext,
} from "./common.ts";

const ID = "claude-code" as const;

export const claudeCode: Adapter = {
  id: ID,
  name: "Claude Code",
  scan(ctx) {
    const scan = emptyScan(ID, "Claude Code");
    const claudeDir = path.join(ctx.home, ".claude");
    const globalJson = path.join(ctx.home, ".claude.json");
    scan.detected = exists(claudeDir) || exists(globalJson);

    const refs: FileRef[] = [
      { file: path.join(claudeDir, "settings.json"), scope: "user" },
      { file: path.join(claudeDir, "settings.local.json"), scope: "user" },
    ];
    for (const p of ctx.projects) {
      refs.push({ file: path.join(p, ".claude", "settings.json"), scope: "project", project: p });
      refs.push({ file: path.join(p, ".claude", "settings.local.json"), scope: "local", project: p });
    }
    for (const ref of refs) readSettings(scan, ref);

    // MCP servers
    const g = readJson(globalJson);
    if (isObject(g)) {
      scan.files.push(globalJson);
      scan.secrets.push(...scanMcpServers(ID, g.mcpServers, "mcpServers", { file: globalJson, scope: "user" }));
      if (isObject(g.projects)) {
        for (const [proj, cfg] of Object.entries(g.projects)) {
          if (isObject(cfg)) scan.secrets.push(...scanMcpServers(ID, cfg.mcpServers, `projects["${proj}"].mcpServers`, { file: globalJson, scope: "local", project: proj }));
        }
      }
    }
    for (const p of ctx.projects) {
      const mcp = path.join(p, ".mcp.json");
      const j = readJson(mcp);
      if (!isObject(j)) continue;
      scan.files.push(mcp);
      scan.secrets.push(...scanMcpServers(ID, j.mcpServers, "mcpServers", { file: mcp, scope: "project", project: p }));
    }

    readUsage(scan, path.join(claudeDir, "projects"), ctx);
    return scan;
  },
};

function readSettings(scan: AgentScan, ref: FileRef) {
  const j = readJson(ref.file);
  if (!isObject(j)) return;
  scan.detected = true;
  scan.files.push(ref.file);
  const perms = isObject(j.permissions) ? j.permissions : {};
  for (const decision of ["allow", "ask", "deny"] as const) {
    const list = perms[decision];
    if (!Array.isArray(list)) continue;
    list.forEach((raw, index) => {
      if (typeof raw !== "string") return;
      scan.rules.push(toRule(raw, decision, ref, index));
    });
  }
  const mode = perms.defaultMode;
  if (mode === "bypassPermissions") {
    scan.modes.push({
      agent: ID,
      key: "permissions.defaultMode",
      value: "bypassPermissions",
      ...ref,
      severity: "high",
      why: "every tool call runs without asking — a prompt injection gets your whole shell",
    });
  }
  if (j.skipDangerousModePermissionPrompt === true) {
    scan.modes.push({ agent: ID, key: "skipDangerousModePermissionPrompt", value: "true", ...ref, severity: "medium", why: "--dangerously-skip-permissions starts without the warning prompt" });
  }
  if (j.enableAllProjectMcpServers === true) {
    scan.modes.push({ agent: ID, key: "enableAllProjectMcpServers", value: "true", ...ref, severity: "medium", why: "any cloned repo's .mcp.json servers start without approval" });
  }
  scan.secrets.push(...scanKeyValues(ID, j.env, "env", ref));
  if (typeof j.apiKeyHelper === "string") {
    for (const h of findSecrets(j.apiKeyHelper)) scan.secrets.push({ agent: ID, where: "apiKeyHelper", kind: h.kind, preview: mask(h.value), ...ref });
  }
}

export function toRule(raw: string, decision: Rule["decision"], ref: FileRef, index: number): Rule {
  const { tool, spec } = parseToolRule(raw);
  const isBash = tool === "Bash";
  return makeRule(
    ID,
    raw,
    decision,
    isBash ? SHELL_TOOL : tool,
    spec === undefined ? undefined : isBash ? canonicalShell(spec) : spec,
    ref,
    { kind: "json-array", path: ["permissions", decision], index },
    true,
  );
}

/** Collect Bash commands and tool names from session transcripts inside the window. */
function readUsage(scan: AgentScan, projectsDir: string, ctx: ScanContext) {
  if (!exists(projectsDir)) return;
  scan.usage.available = true;
  for (const dir of listDir(projectsDir)) {
    if (!dir.isDirectory()) continue;
    const d = path.join(projectsDir, dir.name);
    for (const f of listDir(d)) {
      if (!f.isFile() || !f.name.endsWith(".jsonl")) continue;
      const file = path.join(d, f.name);
      if (mtimeMs(file) < ctx.since) continue;
      scan.usage.sessions++;
      let text: string;
      try {
        text = fs.readFileSync(file, "utf8");
      } catch {
        continue;
      }
      for (const line of text.split("\n")) {
        if (!line.includes('"tool_use"')) continue;
        let o: unknown;
        try {
          o = JSON.parse(line);
        } catch {
          continue;
        }
        if (!isObject(o)) continue;
        const cwd = typeof o.cwd === "string" ? realpath(o.cwd) : "";
        const msg = isObject(o.message) ? o.message : undefined;
        const content = msg && Array.isArray(msg.content) ? msg.content : [];
        for (const block of content) {
          if (!isObject(block) || block.type !== "tool_use" || typeof block.name !== "string") continue;
          const input = isObject(block.input) ? block.input : {};
          if (block.name === "Bash" && typeof input.command === "string") push(scan.usage.commands, cwd, input.command);
          else push(scan.usage.tools, cwd, toolKey(block.name, input));
        }
      }
    }
  }
}

function toolKey(name: string, input: Record<string, unknown>): string {
  if (name === "WebFetch" && typeof input.url === "string") {
    try {
      return `WebFetch(domain:${new URL(input.url).hostname})`;
    } catch {
      return name;
    }
  }
  if (name === "Skill" && typeof input.skill === "string") return `Skill(${input.skill})`;
  return name;
}

function push(map: Map<string, string[]>, key: string, value: string) {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}
