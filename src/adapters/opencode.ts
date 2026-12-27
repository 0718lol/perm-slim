/**
 * opencode
 *   rules:  `permission` in ~/.config/opencode/opencode.json(c) and <project>/opencode.json(c):
 *           "allow" for everything, { edit, bash, webfetch, ... } per tool, and
 *           bash: { "git *": "allow", "*": "ask" } per command pattern.
 *   MCP:    mcp.<name>.environment / headers / command
 *   Files are JSONC, so perm-slim reports but does not rewrite them.
 */
import * as path from "node:path";
import { SHELL_TOOL } from "../core/rules.ts";
import { exists, isObject, readJson } from "../util/fsx.ts";
import type { AgentScan, Rule } from "../types.ts";
import { type Adapter, emptyScan, type FileRef, makeRule, scanKeyValues, scanStrings } from "./common.ts";

const ID = "opencode" as const;

export const opencode: Adapter = {
  id: ID,
  name: "opencode",
  scan(ctx) {
    const scan = emptyScan(ID, "opencode");
    const dir = path.join(ctx.home, ".config", "opencode");
    scan.detected = exists(dir);
    const refs: FileRef[] = [];
    for (const name of ["opencode.json", "opencode.jsonc"]) refs.push({ file: path.join(dir, name), scope: "user" });
    for (const p of ctx.projects) for (const name of ["opencode.json", "opencode.jsonc"]) refs.push({ file: path.join(p, name), scope: "project", project: p });
    for (const ref of refs) readConfig(scan, ref);
    return scan;
  },
};

function decisionOf(v: unknown): Rule["decision"] | undefined {
  return v === "allow" || v === "ask" || v === "deny" ? v : undefined;
}

function readConfig(scan: AgentScan, ref: FileRef) {
  const j = readJson(ref.file);
  if (!isObject(j)) return;
  scan.detected = true;
  scan.files.push(ref.file);
  const perm = j.permission;
  if (perm === "allow") {
    scan.modes.push({ agent: ID, key: "permission", value: "allow", ...ref, severity: "high", why: "every tool, including bash, runs without asking" });
  } else if (isObject(perm)) {
    for (const [tool, value] of Object.entries(perm)) {
      const isBash = tool === "bash";
      const name = isBash ? SHELL_TOOL : tool;
      const d = decisionOf(value);
      if (d) {
        scan.rules.push(makeRule(ID, `permission.${tool} = "${d}"`, d, name, undefined, ref, { kind: "none" }, false));
      } else if (isObject(value)) {
        for (const [pattern, v] of Object.entries(value)) {
          const dd = decisionOf(v);
          if (!dd) continue;
          const p = pattern.trim();
          scan.rules.push(makeRule(ID, `permission.${tool}["${pattern}"] = "${dd}"`, dd, name, p === "*" ? undefined : p, ref, { kind: "none" }, false));
        }
      }
    }
  }
  if (isObject(j.mcp)) {
    for (const [name, cfg] of Object.entries(j.mcp)) {
      if (!isObject(cfg)) continue;
      scan.secrets.push(...scanKeyValues(ID, cfg.environment, `mcp.${name}.environment`, ref));
      scan.secrets.push(...scanKeyValues(ID, cfg.headers, `mcp.${name}.headers`, ref));
      scan.secrets.push(...scanStrings(ID, cfg.command, `mcp.${name}.command`, ref));
      scan.secrets.push(...scanStrings(ID, cfg.url, `mcp.${name}.url`, ref));
    }
  }
  if (isObject(j.provider)) {
    for (const [name, cfg] of Object.entries(j.provider)) {
      if (isObject(cfg) && isObject(cfg.options)) scan.secrets.push(...scanKeyValues(ID, cfg.options, `provider.${name}.options`, ref));
    }
  }
}
