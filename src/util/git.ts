import { execFileSync } from "node:child_process";
import * as path from "node:path";

function git(cwd: string, args: string[]): { ok: boolean; out: string } {
  try {
    const out = execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 5000 });
    return { ok: true, out: out.trim() };
  } catch {
    return { ok: false, out: "" };
  }
}

export function repoRoot(dir: string): string | undefined {
  const r = git(dir, ["rev-parse", "--show-toplevel"]);
  return r.ok && r.out ? path.resolve(r.out) : undefined;
}

export type IgnoreState = "not-a-repo" | "tracked" | "not-ignored" | "global-only" | "ignored";

/**
 * How safe a private settings file is from `git add .`:
 *  - tracked:      already committed — every push publishes it
 *  - not-ignored:  the next `git add .` commits it
 *  - global-only:  ignored only by *your* global excludes; a teammate, CI box or new
 *                  laptop commits it (this is how the 2026 leak happened)
 *  - ignored:      the repo's own .gitignore covers it
 */
export function ignoreState(file: string): IgnoreState {
  const dir = path.dirname(file);
  const root = repoRoot(dir);
  if (!root) return "not-a-repo";
  const rel = path.relative(root, file).split(path.sep).join("/");
  if (git(root, ["ls-files", "--error-unmatch", "--", rel]).ok) return "tracked";
  const r = git(root, ["check-ignore", "-v", "--no-index", "--", rel]);
  if (!r.ok) return "not-ignored";
  // "<source>:<line>:<pattern>\t<path>" — source inside the repo means the repo protects itself
  const source = r.out.split(":")[0];
  const abs = path.isAbsolute(source) ? source : path.join(root, source);
  const inRepo = abs.startsWith(root + path.sep) && !abs.includes(`${path.sep}.git${path.sep}`);
  return inRepo ? "ignored" : "global-only";
}

/** Files staged for commit (paths relative to repo root). */
export function stagedFiles(cwd: string): string[] {
  const r = git(cwd, ["diff", "--cached", "--name-only", "--diff-filter=ACMR"]);
  return r.ok && r.out ? r.out.split("\n") : [];
}

export function stagedContent(cwd: string, rel: string): string | undefined {
  const r = git(cwd, ["show", `:${rel}`]);
  return r.ok ? r.out : undefined;
}
