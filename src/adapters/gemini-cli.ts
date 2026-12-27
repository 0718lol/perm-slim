/**
 * Gemini CLI
 *   rules:  tools.allowed (and legacy top-level allowedTools) in ~/.gemini/settings.json
 *           and <project>/.gemini/settings.json. Shell entries use prefix matching:
 *           run_shell_command(git) allows `git push --force`, so they normalise to `git *`.
 *   modes:  defaultApprovalMode / approvalMode = yolo, tools.autoAccept, mcpServers.x.trust
 *   MCP:    mcpServers env / headers / args / url
 */
import * as path from "node:path";
import { SHELL_TOOL } from "../core/rules.ts";
import { exists, isObject, readJson } from "../util/fsx.ts";
import type { AgentScan } from "../types.ts";
import { type Adapter, emptyScan, type FileRef, makeRule, parseToolRule, scanKeyValues, scanMcpServers } from "./common.ts";

const ID = "gemini-cli" as const;
const SHELL_NAMES = new Set(["run_shell_command", "ShellTool"]);

export const geminiCli: Adapter = {
  id: ID,
  name: "Gemini CLI",
  scan(ctx) {
    const scan = emptyScan(ID, "Gemini CLI");
    const dir = path.join(ctx.home, ".gemini");
    scan.detected = exists(path.join(dir, "settings.json")) || exists(path.join(dir, "GEMINI.md"));
    const refs: FileRef[] = [{ file: path.join(dir, "settings.json"), scope: "user" }];
    for (const p of ctx.projects) refs.push({ file: path.join(p, ".gemini", "settings.json"), scope: "project", project: p });
    for (const ref of refs) readSettings(scan, ref);
    scan.notes.push("Gemini CLI does not log tool calls locally — unused-rule detection is unavailable");
    return scan;
  },
};

function readSettings(scan: AgentScan, ref: FileRef) {
  const j = readJson(ref.file);
  if (!isObject(j)) return;
  scan.detected = true;
  scan.files.push(ref.file);
  const tools = isObject(j.tools) ? j.tools : {};
  const lists: Array<{ list: unknown; path: string[] }> = [
    { list: tools.allowed, path: ["tools", "allowed"] },
    { list: j.allowedTools, path: ["allowedTools"] },
  ];
  for (const { list, path: p } of lists) {
    if (!Array.isArray(list)) continue;
    list.forEach((raw, index) => {
      if (typeof raw !== "string") return;
      const { tool, spec } = parseToolRule(raw);
      const shell = SHELL_NAMES.has(tool);
      const pattern = spec === undefined ? undefined : shell ? (spec.trim().endsWith("*") ? spec.trim() : `${spec.trim()} *`) : spec;
      scan.rules.push(makeRule(ID, raw, "allow", shell ? SHELL_TOOL : tool, pattern, ref, { kind: "json-array", path: p, index }, true));
    });
  }

  const general = isObject(j.general) ? j.general : {};
  for (const [where, obj] of [["", j], ["general.", general], ["tools.", tools]] as const) {
    for (const key of ["defaultApprovalMode", "approvalMode"]) {
      if ((obj as Record<string, unknown>)[key] === "yolo") {
        scan.modes.push({ agent: ID, key: `${where}${key}`, value: "yolo", ...ref, severity: "high", why: "every tool call is auto-approved" });
      }
    }
  }
  if (tools.autoAccept === true || j.autoAccept === true) {
    scan.modes.push({ agent: ID, key: "tools.autoAccept", value: "true", ...ref, severity: "low", why: "read-only tool calls are auto-approved" });
  }
  if (isObject(j.mcpServers)) {
    for (const [name, cfg] of Object.entries(j.mcpServers)) {
      if (isObject(cfg) && cfg.trust === true) {
        scan.modes.push({ agent: ID, key: `mcpServers.${name}.trust`, value: "true", ...ref, severity: "medium", why: "every tool of this MCP server runs without confirmation" });
      }
    }
  }
  scan.secrets.push(...scanMcpServers(ID, j.mcpServers, "mcpServers", ref));
  scan.secrets.push(...scanKeyValues(ID, j.env, "env", ref));
}
