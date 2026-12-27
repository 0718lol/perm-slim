import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { parseJsonc } from "./jsonc.ts";

/** Home directory; PERM_SLIM_HOME lets tests and the pack smoke test sandbox it. */
export function getHome(): string {
  return process.env.PERM_SLIM_HOME || os.homedir();
}

export function exists(p: string): boolean {
  try {
    fs.accessSync(p);
    return true;
  } catch {
    return false;
  }
}

export function isFile(p: string): boolean {
  try {
    return fs.lstatSync(p).isFile();
  } catch {
    return false;
  }
}

export function readText(p: string): string | undefined {
  try {
    // never follow symlinks out of the scanned tree into something unexpected
    if (fs.lstatSync(p).isSymbolicLink()) return undefined;
    return fs.readFileSync(p, "utf8");
  } catch {
    return undefined;
  }
}

/** Parse JSON or JSONC; undefined when missing or invalid. */
export function readJson(p: string): unknown {
  const text = readText(p);
  if (text === undefined) return undefined;
  try {
    return parseJsonc(text);
  } catch {
    return undefined;
  }
}

export function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function listDir(p: string): fs.Dirent[] {
  try {
    return fs.readdirSync(p, { withFileTypes: true });
  } catch {
    return [];
  }
}

/** Recursively list files under dir (no symlinks), filtered by predicate, bounded by depth. */
export function walkFiles(dir: string, accept: (file: string) => boolean, maxDepth = 6): string[] {
  const out: string[] = [];
  const visit = (d: string, depth: number) => {
    if (depth > maxDepth) return;
    for (const e of listDir(d)) {
      const full = path.join(d, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        visit(full, depth + 1);
      } else if (e.isFile() && accept(full)) out.push(full);
    }
  };
  visit(dir, 0);
  return out;
}

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", ".venv", "venv", "__pycache__", "target", ".cache", "Library"]);

const realCache = new Map<string, string>();
/** realpath with a cache; falls back to the input when it does not exist. */
export function realpath(p: string): string {
  if (!p) return p;
  let r = realCache.get(p);
  if (r === undefined) {
    try {
      r = fs.realpathSync(p);
    } catch {
      r = p;
    }
    realCache.set(p, r);
  }
  return r;
}

export function mtimeMs(p: string): number {
  try {
    return fs.statSync(p).mtimeMs;
  } catch {
    return 0;
  }
}

/** `~/x` for display. */
export function tildify(p: string): string {
  const home = getHome();
  return p === home ? "~" : p.startsWith(home + path.sep) ? "~" + p.slice(home.length) : p;
}
