#!/usr/bin/env node
import "./util/quiet-warnings.ts";
import { realpathSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { ADAPTERS } from "./adapters/index.ts";
import { overallScore, runChecks } from "./core/checks.ts";
import { collect } from "./core/collect.ts";
import { c, renderTerminal, toJson } from "./core/report.ts";
import { applyFix, listBackups, planFix, planSize, restore } from "./fix.ts";
import { checkStaged, installHook } from "./guard.ts";
import { tildify } from "./util/fsx.ts";
import { severityRank } from "./core/rules.ts";
import type { AgentId, Report, Severity } from "./types.ts";
import { VERSION } from "./version.ts";

process.stdout.on("error", (err: NodeJS.ErrnoException) => {
  if (err.code === "EPIPE") process.exit(0);
  throw err;
});

interface CliOptions {
  command: "scan" | "fix" | "restore" | "guard" | "agents";
  arg?: string;
  agents?: AgentId[];
  projects: string[];
  roots: string[];
  days: number;
  json: boolean;
  apply: boolean;
  includeUnused: boolean;
  verbose: boolean;
  minScore?: number;
  failOn?: Severity;
  install: boolean;
  allowLocal: boolean;
  noKnown: boolean;
  help: boolean;
  version: boolean;
}

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export function parseArgs(argv: string[]): CliOptions {
  const o: CliOptions = {
    command: "scan",
    projects: [],
    roots: [],
    days: 30,
    json: false,
    apply: false,
    includeUnused: false,
    verbose: false,
    install: false,
    allowLocal: false,
    noKnown: false,
    help: false,
    version: false,
  };
  const value = (i: number, flag: string) => {
    const v = argv[i + 1];
    if (v === undefined || v.startsWith("--")) throw new Error(`${flag} needs a value`);
    return v;
  };
  let commandSet = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    switch (a) {
      case "-h":
      case "--help":
        o.help = true;
        break;
      case "-v":
      case "--version":
        o.version = true;
        break;
      case "--json":
        o.json = true;
        break;
      case "--apply":
        o.apply = true;
        break;
      case "--include-unused":
        o.includeUnused = true;
        break;
      case "--verbose":
        o.verbose = true;
        break;
      case "--install":
        o.install = true;
        break;
      case "--allow-local":
        o.allowLocal = true;
        break;
      case "--no-known-projects":
        o.noKnown = true;
        break;
      case "--agent": {
        const ids = value(i++, a).split(",").map((s) => s.trim()) as AgentId[];
        const known = ADAPTERS.map((x) => x.id);
        const bad = ids.filter((id) => !known.includes(id));
        if (bad.length) throw new Error(`unknown agent: ${bad.join(", ")} (known: ${known.join(", ")})`);
        o.agents = ids;
        break;
      }
      case "--project":
      case "-p":
        o.projects.push(value(i++, a));
        break;
      case "--root":
        o.roots.push(value(i++, a));
        break;
      case "--days": {
        const n = Number(value(i++, a));
        if (!Number.isFinite(n) || n <= 0) throw new Error("--days must be a positive number");
        o.days = n;
        break;
      }
      case "--min-score": {
        const n = Number(value(i++, a));
        if (!Number.isFinite(n) || n < 0 || n > 100) throw new Error("--min-score must be 0-100");
        o.minScore = n;
        break;
      }
      case "--fail-on": {
        const s = value(i++, a) as Severity;
        if (!SEVERITIES.includes(s)) throw new Error(`--fail-on must be one of ${SEVERITIES.join(", ")}`);
        o.failOn = s;
        break;
      }
      default:
        if (a.startsWith("-")) throw new Error(`unknown option ${a}`);
        if (!commandSet && ["scan", "fix", "restore", "guard", "agents"].includes(a)) {
          o.command = a as CliOptions["command"];
          commandSet = true;
          break;
        }
        if (o.command === "restore" && !o.arg) {
          o.arg = a;
          break;
        }
        throw new Error(`unexpected argument ${a}`);
    }
  }
  return o;
}

function buildReport(opts: CliOptions): Report {
  const { scans } = collect({
    days: opts.days,
    agents: opts.agents,
    projects: opts.projects,
    roots: opts.roots,
    cwd: process.cwd(),
    knownProjects: !opts.noKnown,
  });
  const findings = runChecks(scans);
  const s = overallScore(scans, findings);
  return {
    version: VERSION,
    generatedAt: new Date().toISOString(),
    days: opts.days,
    agents: scans,
    findings,
    score: s.score,
    grade: s.grade,
    ruleCount: scans.reduce((n, a) => n + a.rules.length, 0),
  };
}

export async function main(argv: string[]): Promise<number> {
  let opts: CliOptions;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    console.error(`error: ${(err as Error).message}\nrun perm-slim --help for usage`);
    return 2;
  }
  if (opts.help) {
    console.log(HELP);
    return 0;
  }
  if (opts.version) {
    console.log(`perm-slim v${VERSION}`);
    return 0;
  }

  switch (opts.command) {
    case "agents": {
      const { scans, projects } = collect({ days: opts.days, projects: opts.projects, roots: opts.roots, cwd: process.cwd(), knownProjects: !opts.noKnown });
      for (const s of scans) {
        console.log(`${s.detected ? c.green("✔") : c.dim("✘")} ${s.name.padEnd(12)} ${c.dim(s.files.map(tildify).join(", ") || "—")}`);
      }
      console.log(c.dim(`\nprojects inspected: ${projects.length}`));
      return 0;
    }
    case "restore":
      return runRestore(opts);
    case "guard":
      return runGuard(opts);
    case "fix":
      return runFix(opts);
    default:
      return runScan(opts);
  }
}

function runScan(opts: CliOptions): number {
  const report = buildReport(opts);
  console.log(opts.json ? toJson(report) : renderTerminal(report, { verbose: opts.verbose }));
  let code = 0;
  if (opts.minScore !== undefined && report.score < opts.minScore) {
    if (!opts.json) console.error(c.red(`✖ score ${report.score} is below --min-score ${opts.minScore}`));
    code = 1;
  }
  if (opts.failOn) {
    const bad = report.findings.filter((f) => severityRank(f.severity) <= severityRank(opts.failOn!));
    if (bad.length) {
      if (!opts.json) console.error(c.red(`✖ ${bad.length} finding(s) at or above ${opts.failOn}`));
      code = 1;
    }
  }
  return code;
}

function runFix(opts: CliOptions): number {
  const report = buildReport(opts);
  const plan = planFix(report.findings, { includeUnused: opts.includeUnused });
  const n = planSize(plan);
  if (opts.json && !opts.apply) {
    console.log(
      JSON.stringify(
        {
          remove: [...plan.removals].map(([file, items]) => ({ file, rules: items.map((i) => ({ rule: i.finding.subject, check: i.finding.check })) })),
          gitignore: plan.gitignore,
          manual: plan.manual.map(({ rule: _r, ...f }) => f),
        },
        null,
        2,
      ),
    );
    return 0;
  }
  console.log("");
  console.log(`  ${c.bold("perm-slim fix")} ${opts.apply ? "" : c.dim("(dry run — add --apply to write)")}`);
  if (!n && !plan.gitignore.length) console.log(c.green("\n  nothing to slim down ✔"));
  for (const [file, items] of plan.removals) {
    console.log(`\n  ${c.bold(tildify(file))}`);
    for (const it of items) console.log(`    ${c.red("−")} ${it.finding.subject}  ${c.dim(`(${it.finding.check})`)}`);
  }
  for (const repo of plan.gitignore) console.log(`\n  ${c.bold(tildify(path.join(repo, ".gitignore")))}\n    ${c.green("+")} .claude/settings.local.json`);
  const secrets = report.findings.filter((f) => f.check === "secret-in-rule");
  if (secrets.length) console.log(c.yellow(`\n  ! ${secrets.length} rule(s) contained secrets: removing them is not enough — rotate those keys.`));
  if (!opts.includeUnused) {
    const unused = report.findings.filter((f) => f.check === "unused" && f.fixable).length;
    if (unused) console.log(c.dim(`\n  ${unused} never-used rule(s) kept; add --include-unused to remove them too`));
  }
  if (plan.manual.length) {
    console.log(c.dim(`\n  ${plan.manual.length} finding(s) need a decision from you (YOLO modes, wide wildcards, secrets in MCP config) — see \`perm-slim\``));
  }

  if (!opts.apply) {
    if (n || plan.gitignore.length) console.log(`\n  → ${c.bold(`${n} rule(s)`)} to remove${plan.gitignore.length ? `, ${plan.gitignore.length} .gitignore(s) to harden` : ""}. Re-run with ${c.bold("--apply")}.\n`);
    return 0;
  }
  const before = report.score;
  const res = applyFix(plan);
  const after = buildReport(opts).score;
  for (const s of res.skipped) console.log(c.yellow(`  skipped ${tildify(s.file)}: ${s.reason}`));
  console.log(`\n  ${c.green("✔")} removed ${res.removed} rule(s) · score ${before} → ${c.bold(String(after))}`);
  if (res.manifest.entries.length) console.log(c.dim(`  backup: ${tildify(path.join("~/.perm-slim/backups", res.manifest.id))} · undo with \`perm-slim restore\`\n`));
  return 0;
}

function runRestore(opts: CliOptions): number {
  if (!opts.arg && !opts.apply) {
    const all = listBackups();
    if (!all.length) {
      console.log("no backups yet");
      return 0;
    }
    for (const b of all) console.log(`${b.id}  ${b.removed.length} rule(s) removed · ${b.entries.length} file(s)`);
    console.log(c.dim("\nrestore the latest with `perm-slim restore --apply`, or a specific one with `perm-slim restore <id>`"));
    return 0;
  }
  try {
    const r = restore(opts.arg);
    for (const f of r.restored) console.log(`${c.green("↺")} ${tildify(f)}`);
    console.log(`restored backup ${r.manifest.id}`);
    return 0;
  } catch (err) {
    console.error(`error: ${(err as Error).message}`);
    return 1;
  }
}

function runGuard(opts: CliOptions): number {
  try {
    if (opts.install) {
      const r = installHook(process.cwd());
      console.log(r.status === "already" ? `pre-commit guard already installed: ${r.hook}` : `${c.green("✔")} pre-commit guard ${r.status}: ${r.hook}`);
      return 0;
    }
    const problems = checkStaged(process.cwd(), { allowLocal: opts.allowLocal });
    if (!problems.length) return 0;
    console.error(c.red(c.bold("\nperm-slim guard: commit blocked")));
    for (const p of problems) console.error(`  ${c.red("✖")} ${p.file} ${p.reason}`);
    console.error(c.dim("\n  unstage with: git restore --staged <file>   ·   add .claude/settings.local.json to .gitignore\n"));
    return 1;
  } catch (err) {
    console.error(`error: ${(err as Error).message}`);
    return 2;
  }
}

const HELP = `perm-slim v${VERSION} — health check & slim-down for your AI coding agent's permission rules

Usage
  perm-slim                      scan every detected agent (Claude Code, Codex, Gemini CLI, Cursor, opencode)
  perm-slim fix                  dry run: rules that leak secrets, duplicates, redundant & one-off rules
  perm-slim fix --apply          remove them (backed up) and git-ignore .claude/settings.local.json
  perm-slim restore              list backups · restore --apply (latest) · restore <id>
  perm-slim guard                pre-commit check: block staged agent configs with secrets
  perm-slim guard --install      install it as a git pre-commit hook
  perm-slim agents               which agents and config files were found

Options
  -p, --project <dir>            also inspect this project (repeatable; cwd is always included)
  --root <dir>                   find every project with agent configs under <dir>
  --no-known-projects            skip projects remembered in ~/.claude.json / Codex trust list
  --agent <ids>                  limit to agents: ${ADAPTERS.map((a) => a.id).join(",")}
  --days <n>                     usage window for unused-rule detection (default 30)
  --include-unused               fix: also remove rules never used in the window
  --json                         machine-readable output (secrets are always masked)
  --min-score <n>                exit 1 if the score is below n (CI)
  --fail-on <severity>           exit 1 on any finding at or above: critical|high|medium|low
  --verbose                      list every slim-down finding
`;

function isEntry(): boolean {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntry()) {
  main(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
