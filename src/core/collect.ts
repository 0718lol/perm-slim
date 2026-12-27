import * as path from "node:path";
import { ADAPTERS } from "../adapters/index.ts";
import type { ScanContext } from "../adapters/index.ts";
import { exists, getHome, isObject, readJson, readText, realpath, walkFiles } from "../util/fsx.ts";
import { parseToml } from "../util/toml.ts";
import type { AgentId, AgentScan } from "../types.ts";

export interface CollectOptions {
  days: number;
  agents?: AgentId[];
  /** explicit project dirs */
  projects?: string[];
  /** directories to search recursively for project-level agent configs */
  roots?: string[];
  cwd?: string;
  /** include projects the agents themselves remember (~/.claude.json, Codex trust list) */
  knownProjects?: boolean;
}

const MARKERS = [
  path.join(".claude", "settings.local.json"),
  path.join(".claude", "settings.json"),
  ".mcp.json",
  path.join(".gemini", "settings.json"),
  path.join(".cursor", "cli.json"),
  path.join(".cursor", "mcp.json"),
  path.join(".codex", "config.toml"),
  "opencode.json",
  "opencode.jsonc",
];

/** Project dirs to inspect: cwd, explicit, known to agents, and found under --root. */
export function discoverProjects(opts: CollectOptions, home = getHome()): string[] {
  const set = new Set<string>();
  const realHome = realpath(home);
  const add = (p: string) => {
    if (!exists(p)) return;
    // /var vs /private/var, symlinked workspaces: one project, one entry
    const abs = realpath(path.resolve(p));
    if (abs !== realHome) set.add(abs);
  };
  if (opts.cwd) add(opts.cwd);
  for (const p of opts.projects ?? []) add(p);
  if (opts.knownProjects !== false) {
    const g = readJson(path.join(home, ".claude.json"));
    if (isObject(g) && isObject(g.projects)) for (const p of Object.keys(g.projects)) add(p);
    const codexCfg = readText(path.join(home, ".codex", "config.toml"));
    if (codexCfg) {
      const t = parseToml(codexCfg);
      if (isObject(t.projects)) for (const p of Object.keys(t.projects)) add(p);
    }
  }
  for (const root of opts.roots ?? []) {
    const files = walkFiles(path.resolve(root), (f) => MARKERS.some((m) => f.endsWith(path.sep + m)), 8);
    for (const f of files) {
      const marker = MARKERS.find((m) => f.endsWith(path.sep + m))!;
      add(f.slice(0, f.length - marker.length - 1));
    }
  }
  return [...set].sort();
}

export function collect(opts: CollectOptions): { scans: AgentScan[]; projects: string[] } {
  const home = getHome();
  const projects = discoverProjects(opts, home);
  const ctx: ScanContext = { home, projects, days: opts.days, since: Date.now() - opts.days * 86_400_000 };
  const adapters = opts.agents?.length ? ADAPTERS.filter((a) => opts.agents!.includes(a.id)) : ADAPTERS;
  const scans = adapters.map((a) => {
    try {
      return a.scan(ctx);
    } catch (err) {
      return {
        id: a.id,
        name: a.name,
        detected: false,
        files: [],
        rules: [],
        modes: [],
        secrets: [],
        usage: { available: false, sessions: 0, commands: new Map(), tools: new Map() },
        notes: [`scan failed: ${(err as Error).message}`],
      } satisfies AgentScan;
    }
  });
  return { scans, projects };
}
