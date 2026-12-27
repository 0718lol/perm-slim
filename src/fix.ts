/**
 * Reversible slim-down. `fix` removes rules that leak secrets, duplicate or
 * are covered by another rule, one-off approvals, and (opt-in) rules never
 * used, then adds `.claude/settings.local.json` to the repo's .gitignore.
 *
 * Every touched file is copied to ~/.perm-slim/backups/<id>/ first (0700 dir,
 * 0600 files — the backup holds the same secrets the original did), with a
 * manifest so `restore` puts everything back byte-for-byte.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { stripJsonc } from "./util/jsonc.ts";
import { getHome, isObject, readText } from "./util/fsx.ts";
import type { Finding, Rule } from "./types.ts";

export interface FixPlan {
  /** file → rules to remove */
  removals: Map<string, { rule: Rule; finding: Finding }[]>;
  /** repo dirs whose .gitignore should get `.claude/settings.local.json` */
  gitignore: string[];
  /** reported but not auto-fixable */
  manual: Finding[];
}

export interface FixOptions {
  includeUnused?: boolean;
}

const AUTO = new Set(["secret-in-rule", "duplicate", "redundant", "one-off"]);

export function planFix(findings: Finding[], opts: FixOptions = {}): FixPlan {
  const removals = new Map<string, { rule: Rule; finding: Finding }[]>();
  const gitignore = new Set<string>();
  const manual: Finding[] = [];
  const taken = new Set<Rule>();
  for (const f of findings) {
    const auto = AUTO.has(f.check) || (opts.includeUnused && f.check === "unused");
    if (f.check === "local-settings-not-ignored" && f.fixable && f.project) {
      gitignore.add(f.project);
      continue;
    }
    if (!auto) {
      if (f.severity !== "info" && f.check !== "unused") manual.push(f);
      continue;
    }
    if (!f.fixable || !f.rule || f.rule.locator.kind !== "json-array" || taken.has(f.rule)) {
      if (!f.fixable && f.check !== "unused") manual.push(f);
      continue;
    }
    taken.add(f.rule);
    const list = removals.get(f.rule.file) ?? [];
    list.push({ rule: f.rule, finding: f });
    removals.set(f.rule.file, list);
  }
  return { removals, gitignore: [...gitignore].sort(), manual };
}

export function planSize(plan: FixPlan): number {
  let n = 0;
  for (const l of plan.removals.values()) n += l.length;
  return n;
}

interface ManifestEntry {
  original: string;
  backup?: string;
  /** file did not exist before fix (e.g. a new .gitignore) */
  created?: boolean;
}

export interface Manifest {
  id: string;
  createdAt: string;
  entries: ManifestEntry[];
  removed: { file: string; rule: string; check: string }[];
}

export function backupsDir(): string {
  return path.join(getHome(), ".perm-slim", "backups");
}

export interface ApplyResult {
  manifest: Manifest;
  removed: number;
  skipped: { file: string; reason: string }[];
}

export function applyFix(plan: FixPlan): ApplyResult {
  const id = new Date().toISOString().replace(/[:.]/g, "-");
  const dir = path.join(backupsDir(), id);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const manifest: Manifest = { id, createdAt: new Date().toISOString(), entries: [], removed: [] };
  const skipped: ApplyResult["skipped"] = [];
  let removed = 0;
  let n = 0;

  const backup = (file: string) => {
    if (manifest.entries.some((e) => e.original === file)) return;
    if (!fs.existsSync(file)) {
      manifest.entries.push({ original: file, created: true });
      return;
    }
    const dest = path.join(dir, `${n++}-${path.basename(file)}`);
    fs.copyFileSync(file, dest);
    fs.chmodSync(dest, 0o600);
    manifest.entries.push({ original: file, backup: dest });
  };

  for (const [file, items] of plan.removals) {
    const text = readText(file);
    if (text === undefined) {
      skipped.push({ file, reason: "file vanished" });
      continue;
    }
    if (hasComments(text)) {
      skipped.push({ file, reason: "file has comments; edit it by hand to keep them" });
      continue;
    }
    let json: unknown;
    try {
      json = JSON.parse(stripJsonc(text));
    } catch {
      skipped.push({ file, reason: "invalid JSON" });
      continue;
    }
    // group by array path, remove from the highest index down
    const byPath = new Map<string, { path: string[]; items: typeof items }>();
    for (const it of items) {
      if (it.rule.locator.kind !== "json-array") continue;
      const key = it.rule.locator.path.join("\u0000");
      const g = byPath.get(key) ?? { path: it.rule.locator.path, items: [] };
      g.items.push(it);
      byPath.set(key, g);
    }
    let changed = 0;
    for (const g of byPath.values()) {
      const arr = getPath(json, g.path);
      if (!Array.isArray(arr)) continue;
      const sorted = [...g.items].sort((a, b) => (b.rule.locator as { index: number }).index - (a.rule.locator as { index: number }).index);
      for (const it of sorted) {
        const idx = (it.rule.locator as { index: number }).index;
        // the file changed since the scan: never remove a different rule
        if (arr[idx] !== it.rule.raw) {
          skipped.push({ file, reason: `rule moved since scan: ${it.finding.subject}` });
          continue;
        }
        arr.splice(idx, 1);
        changed++;
        manifest.removed.push({ file, rule: it.finding.subject, check: it.finding.check });
      }
    }
    if (!changed) continue;
    backup(file);
    fs.writeFileSync(file, JSON.stringify(json, null, detectIndent(text)) + (text.endsWith("\n") ? "\n" : ""));
    removed += changed;
  }

  for (const repo of plan.gitignore) {
    const gi = path.join(repo, ".gitignore");
    const cur = readText(gi) ?? "";
    if (/^\/?\.claude\/settings\.local\.json\s*$/m.test(cur)) continue;
    backup(gi);
    const sep = cur === "" || cur.endsWith("\n") ? "" : "\n";
    fs.writeFileSync(gi, `${cur}${sep}# private agent permissions (added by perm-slim)\n.claude/settings.local.json\n`);
  }

  fs.writeFileSync(path.join(dir, "manifest.json"), JSON.stringify(manifest, null, 2), { mode: 0o600 });
  if (!manifest.entries.length) fs.rmSync(dir, { recursive: true, force: true });
  return { manifest, removed, skipped };
}

export function listBackups(): Manifest[] {
  const dir = backupsDir();
  let names: string[] = [];
  try {
    names = fs.readdirSync(dir);
  } catch {
    return [];
  }
  const out: Manifest[] = [];
  for (const name of names.sort()) {
    if (name.endsWith(".restored")) continue;
    try {
      out.push(JSON.parse(fs.readFileSync(path.join(dir, name, "manifest.json"), "utf8")));
    } catch {
      /* not a backup */
    }
  }
  return out;
}

/** Put every file of a backup back. Returns restored paths. */
export function restore(id?: string): { manifest: Manifest; restored: string[] } {
  const all = listBackups();
  const m = id ? all.find((b) => b.id === id || b.id.startsWith(id)) : all[all.length - 1];
  if (!m) throw new Error(id ? `no backup ${id}` : "no backups yet");
  const base = path.join(backupsDir(), m.id);
  const restored: string[] = [];
  for (const e of m.entries) {
    if (e.created) {
      fs.rmSync(e.original, { force: true });
      restored.push(e.original);
    } else if (e.backup) {
      // backups only ever live inside this backup dir
      const src = path.resolve(e.backup);
      if (!src.startsWith(base + path.sep)) throw new Error(`refusing to restore from outside the backup: ${src}`);
      fs.mkdirSync(path.dirname(e.original), { recursive: true });
      fs.copyFileSync(src, e.original);
      restored.push(e.original);
    }
  }
  fs.renameSync(base, `${base}.restored`);
  return { manifest: m, restored };
}

function hasComments(text: string): boolean {
  return stripJsonc(text).replace(/\s+/g, "") !== text.replace(/,(\s*[}\]])/g, "$1").replace(/\s+/g, "");
}

function getPath(obj: unknown, p: string[]): unknown {
  let cur = obj;
  for (const k of p) {
    if (!isObject(cur)) return undefined;
    cur = cur[k];
  }
  return cur;
}

function detectIndent(text: string): number | string {
  const m = /\n([ \t]+)\S/.exec(text);
  if (!m) return 2;
  return m[1].includes("\t") ? "\t" : m[1].length;
}
