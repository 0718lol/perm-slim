/**
 * Cursor (CLI agent + MCP)
 *   rules:  permissions.allow / deny in ~/.cursor/cli-config.json and <project>/.cursor/cli.json.
 *           Shell(git) allows any git invocation, so it normalises to `git *`.
 *   MCP:    ~/.cursor/mcp.json, <project>/.cursor/mcp.json
 *   Cursor IDE's auto-run ("YOLO") toggle lives in an internal SQLite store and is not read.
 */
import * as path from "node:path";
import { SHELL_TOOL } from "../core/rules.ts";
import { exists, isObject, readJson } from "../util/fsx.ts";
import type { AgentScan } from "../types.ts";
import { type Adapter, emptyScan, type FileRef, makeRule, parseToolRule, scanMcpServers } from "./common.ts";

const ID = "cursor" as const;

export const cursor: Adapter = {
  id: ID,
  name: "Cursor",
  scan(ctx) {
    const scan = emptyScan(ID, "Cursor");
    const dir = path.join(ctx.home, ".cursor");
    scan.detected = exists(dir);
    const refs: FileRef[] = [{ file: path.join(dir, "cli-config.json"), scope: "user" }];
    for (const p of ctx.projects) refs.push({ file: path.join(p, ".cursor", "cli.json"), scope: "project", project: p });
    for (const ref of refs) readCli(scan, ref);

    const mcpRefs: FileRef[] = [{ file: path.join(dir, "mcp.json"), scope: "user" }];
    for (const p of ctx.projects) mcpRefs.push({ file: path.join(p, ".cursor", "mcp.json"), scope: "project", project: p });
    for (const ref of mcpRefs) {
      const j = readJson(ref.file);
      if (!isObject(j)) continue;
      scan.files.push(ref.file);
      scan.secrets.push(...scanMcpServers(ID, j.mcpServers, "mcpServers", ref));
    }
    if (scan.detected) scan.notes.push("Cursor IDE auto-run mode is stored in Cursor's internal database and is not checked");
    return scan;
  },
};

function readCli(scan: AgentScan, ref: FileRef) {
  const j = readJson(ref.file);
  if (!isObject(j)) return;
  scan.detected = true;
  scan.files.push(ref.file);
  const perms = isObject(j.permissions) ? j.permissions : {};
  for (const decision of ["allow", "deny"] as const) {
    const list = perms[decision];
    if (!Array.isArray(list)) continue;
    list.forEach((raw, index) => {
      if (typeof raw !== "string") return;
      const { tool, spec } = parseToolRule(raw);
      const shell = tool === "Shell";
      const pattern = spec === undefined ? undefined : shell ? (spec.trim().endsWith("*") ? spec.trim() : `${spec.trim()} *`) : spec;
      scan.rules.push(makeRule(ID, raw, decision, shell ? SHELL_TOOL : tool, pattern, ref, { kind: "json-array", path: ["permissions", decision], index }, true));
    });
  }
}
