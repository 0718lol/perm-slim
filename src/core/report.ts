import { tildify } from "../util/fsx.ts";
import type { AgentScan, Finding, Report, Severity } from "../types.ts";
import { score } from "./checks.ts";

const useColor = () => process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code: string) => (s: string) => (useColor() ? `\x1b[${code}m${s}\x1b[0m` : s);
export const c = {
  bold: paint("1"),
  dim: paint("2"),
  red: paint("31"),
  green: paint("32"),
  yellow: paint("33"),
  blue: paint("34"),
  magenta: paint("35"),
  cyan: paint("36"),
};

const SEV_STYLE: Record<Severity, (s: string) => string> = {
  critical: (s) => c.bold(c.red(s)),
  high: c.red,
  medium: c.yellow,
  low: c.cyan,
  info: c.dim,
};
const SEV_ICON: Record<Severity, string> = { critical: "✖", high: "▲", medium: "●", low: "○", info: "·" };

const SLIM = new Set(["redundant", "duplicate", "one-off", "unused"]);

export interface RenderOptions {
  verbose?: boolean;
}

export function renderTerminal(report: Report, opts: RenderOptions = {}): string {
  const out: string[] = [];
  const detected = report.agents.filter((a) => a.detected);
  out.push("");
  out.push(`  ${c.bold("perm-slim")} — agent permission health check`);
  out.push(c.dim(`  scanned: ${detected.length}/${report.agents.length} agents · ${report.ruleCount} rules · usage window ${report.days}d`));
  out.push("");

  for (const agent of report.agents) {
    if (!agent.detected) continue;
    const fs = report.findings.filter((f) => f.agent === agent.id);
    const s = score(fs);
    const allow = agent.rules.filter((r) => r.decision === "allow").length;
    out.push(`  ${c.bold(`● ${agent.name}`)}  ${c.dim(`[${agent.id}]`)}`);
    const usage = agent.usage.available ? `${agent.usage.sessions} sessions read` : "no local usage logs";
    out.push(c.dim(`    files: ${agent.files.length} · allow rules: ${allow} · ${usage}`));

    const risk = fs.filter((f) => !SLIM.has(f.check));
    const slim = fs.filter((f) => SLIM.has(f.check));
    for (const f of risk) out.push(...renderFinding(f));
    if (slim.length) {
      const counts = countBy(slim.map((f) => f.check));
      out.push(`    ${c.cyan("✂")} slim-down: ${slim.length} removable rule(s) — ${Object.entries(counts).map(([k, n]) => `${n} ${k}`).join(", ")}`);
      const shown = opts.verbose ? slim : slim.filter((f) => f.check !== "unused").slice(0, 8);
      for (const f of shown) out.push(...renderFinding(f));
      const hidden = slim.length - shown.length;
      if (hidden > 0) out.push(c.dim(`      … ${hidden} more (--verbose to list)`));
    }
    for (const n of agent.notes) out.push(c.dim(`    note: ${n}`));
    out.push(`    health score: ${scoreColor(s.score)(`${s.score}/100 (${s.grade})`)}`);
    out.push("");
  }
  if (!detected.length) out.push(c.dim("  no supported agent found on this machine\n"));

  const counts = countBy(report.findings.map((f) => f.severity));
  const removable = report.findings.filter((f) => f.fixable && SLIM.has(f.check) && f.check !== "unused").length;
  const secretRules = report.findings.filter((f) => f.check === "secret-in-rule").length;
  out.push("  " + "─".repeat(46));
  out.push(
    `  overall score: ${scoreColor(report.score)(`${report.score}/100 (${report.grade})`)} · ` +
      (["critical", "high", "medium", "low"] as Severity[]).map((s) => SEV_STYLE[s](`${counts[s] ?? 0} ${s}`)).join(" · "),
  );
  if (secretRules || removable) {
    const parts = [];
    if (secretRules) parts.push(`${secretRules} rule(s) with secrets`);
    if (removable) parts.push(`${removable} dead rule(s)`);
    out.push(`  run ${c.bold("perm-slim fix")} to preview removing ${parts.join(" + ")} (backed up, reversible)`);
  }
  out.push("");
  return out.join("\n");
}

function renderFinding(f: Finding): string[] {
  const style = SEV_STYLE[f.severity];
  const lines = [`    ${style(`${SEV_ICON[f.severity]} ${f.severity.padEnd(8)}`)} ${c.bold(f.check)}  ${truncate(f.subject, 90)}`];
  lines.push(c.dim(`               ${f.message}`));
  lines.push(c.dim(`               ${tildify(f.file)}`));
  if (f.suggestion) lines.push(`               ${c.green("→")} ${f.suggestion}`);
  return lines;
}

function scoreColor(s: number) {
  return s >= 90 ? c.green : s >= 70 ? c.yellow : c.red;
}

function truncate(s: string, n: number): string {
  const one = s.replace(/\s+/g, " ");
  return one.length > n ? one.slice(0, n - 1) + "…" : one;
}

function countBy(xs: string[]): Record<string, number> {
  const o: Record<string, number> = {};
  for (const x of xs) o[x] = (o[x] ?? 0) + 1;
  return o;
}

/** JSON output: aggregate, secret-masked, no raw rule text with secrets. */
export function toJson(report: Report): string {
  return JSON.stringify(
    {
      version: report.version,
      generatedAt: report.generatedAt,
      days: report.days,
      score: report.score,
      grade: report.grade,
      ruleCount: report.ruleCount,
      agents: report.agents.map((a: AgentScan) => ({
        id: a.id,
        name: a.name,
        detected: a.detected,
        files: a.files,
        allowRules: a.rules.filter((r) => r.decision === "allow").length,
        usage: { available: a.usage.available, sessions: a.usage.sessions },
        score: score(report.findings.filter((f) => f.agent === a.id)).score,
        notes: a.notes,
      })),
      findings: report.findings.map(({ rule: _rule, ...f }) => f),
    },
    null,
    2,
  );
}
