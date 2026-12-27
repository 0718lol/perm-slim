import * as path from "node:path";
import { isShell } from "../adapters/common.ts";
import { ignoreState, type IgnoreState } from "../util/git.ts";
import { tildify } from "../util/fsx.ts";
import type { AgentScan, Finding, Rule, Scope, Severity } from "../types.ts";
import { covers, generalise, matchesCommand, oneOffReason, severityRank, shellRisks, splitCommand } from "./rules.ts";
import { findSecrets, mask, redact } from "./secrets.ts";

export interface CheckOptions {
  /** minimum sessions in the window before "unused" findings are trusted */
  minSessions?: number;
  /** minimum recorded shell commands before shell rules can be called unused */
  minCommands?: number;
  /** test hook: override git ignore detection */
  ignoreStateOf?: (file: string) => IgnoreState;
}

const SCOPE_BREADTH: Record<Scope, number> = { user: 2, project: 1, local: 0 };

export function runChecks(scans: AgentScan[], opts: CheckOptions = {}): Finding[] {
  const minSessions = opts.minSessions ?? Number(process.env.PERM_SLIM_MIN_SESSIONS ?? 5);
  const minCommands = opts.minCommands ?? 20;
  const ignoreOf = opts.ignoreStateOf ?? ignoreState;
  const findings: Finding[] = [];

  for (const scan of scans) {
    // ---- approval modes -------------------------------------------------
    for (const m of scan.modes) {
      findings.push({
        check: "yolo-mode",
        severity: m.severity,
        agent: scan.id,
        file: m.file,
        project: m.project,
        subject: `${m.key} = ${m.value}`,
        message: m.why,
        suggestion: yoloSuggestion(scan.id),
        fixable: false,
      });
    }

    // ---- literal secrets in config values ---------------------------------
    for (const s of scan.secrets) {
      findings.push({
        check: "secret-in-config",
        severity: s.scope === "project" ? "critical" : "high",
        agent: scan.id,
        file: s.file,
        project: s.project,
        subject: `${s.where} = ${s.preview}`,
        message: `literal ${s.kind} in ${s.scope === "project" ? "a shared, usually committed" : "a"} config file`,
        suggestion: "move it to an env var / secret manager and reference it (${VAR}); rotate it if this file was ever shared",
        fixable: false,
      });
    }

    // ---- rules --------------------------------------------------------------
    const allow = scan.rules.filter((r) => r.decision === "allow");
    const removed = new Set<Rule>();

    for (const r of allow) {
      const hits = findSecrets(r.raw);
      if (hits.length) {
        removed.add(r);
        const g = isShell(r) && r.pattern ? generalise(r.pattern) : undefined;
        findings.push({
          check: "secret-in-rule",
          severity: "critical",
          agent: scan.id,
          file: r.file,
          project: r.project,
          subject: redact(r.raw),
          message: `"don't ask again" saved a secret into this rule: ${hits.map((h) => `${h.kind} ${mask(h.value)}`).join(", ")}`,
          suggestion: redact(`rotate it now, then remove the rule${g ? ` (use \`${display(r, g)}\` and pass the secret via an env var)` : ""}`),
          rule: r,
          fixable: r.editable,
        });
      }
    }

    // duplicates: same tool + pattern + decision more than once where both apply
    const seen = new Map<string, Rule>();
    for (const r of [...allow].sort((a, b) => SCOPE_BREADTH[b.scope] - SCOPE_BREADTH[a.scope])) {
      const key = `${r.tool}\u0000${r.pattern ?? ""}`;
      const prev = seen.get(key);
      if (prev && applies(prev, r)) {
        if (!removed.has(r) && r.editable) {
          removed.add(r);
          findings.push({
            check: "duplicate",
            severity: "low",
            agent: scan.id,
            file: r.file,
            project: r.project,
            subject: redact(r.raw),
            message: prev.file === r.file ? "listed twice in the same file" : `already allowed by ${tildify(prev.file)}`,
            rule: r,
            fixable: true,
          });
        }
        continue;
      }
      if (!prev) seen.set(key, r);
    }

    // redundant: covered by a broader rule that applies at least as widely
    for (const b of allow) {
      if (removed.has(b) || !b.editable) continue;
      const by = allow.find((a) => a !== b && !removed.has(a) && applies(a, b) && covers(a, b));
      if (!by) continue;
      removed.add(b);
      findings.push({
        check: "redundant",
        severity: "low",
        agent: scan.id,
        file: b.file,
        project: b.project,
        subject: redact(b.raw),
        message: `already covered by \`${redact(by.raw)}\`${by.file === b.file ? "" : ` in ${tildify(by.file)}`}`,
        rule: b,
        fixable: true,
      });
    }

    // one-off approvals that will never match again
    for (const r of allow) {
      if (removed.has(r) || !isShell(r) || !r.pattern) continue;
      const why = oneOffReason(r.pattern);
      if (!why) continue;
      removed.add(r);
      const g = generalise(r.pattern);
      findings.push({
        check: "one-off",
        severity: "low",
        agent: scan.id,
        file: r.file,
        project: r.project,
        subject: redact(r.raw),
        message: `one-off approval (${why}); it will almost never match again`,
        suggestion: g ? `drop it, or generalise to \`${display(r, g)}\`` : "drop it and let the agent ask next time",
        rule: r,
        fixable: r.editable,
      });
    }

    // risky rules that stay after the slim-down
    for (const r of allow) {
      if (!isShell(r) || removed.has(r)) continue;
      for (const risk of shellRisks(r.pattern)) {
        const check = risk.cls;
        findings.push({
          check,
          severity: risk.severity,
          agent: scan.id,
          file: r.file,
          project: r.project,
          subject: redact(r.raw),
          message:
            check === "allow-everything"
              ? "allows any shell command without asking"
              : check === "arbitrary-code"
                ? `lets the agent run arbitrary code: ${risk.examples.slice(0, 3).join(", ")}`
                : check === "network-exfil"
                  ? `lets the agent send data anywhere: ${risk.examples.slice(0, 3).join(", ")}`
                  : `allows destructive commands: ${risk.examples.slice(0, 3).join(", ")}`,
          suggestion: riskSuggestion(check, risk.examples),
          rule: r,
          fixable: false,
        });
      }
    }

    // never used in the scan window (evidence-gated)
    if (scan.usage.available && scan.usage.sessions >= minSessions) {
      const allCommands = [...scan.usage.commands.entries()];
      const totalCommands = allCommands.reduce((n, [, c]) => n + c.length, 0);
      for (const r of allow) {
        if (removed.has(r)) continue;
        const used = isShell(r) ? (totalCommands >= minCommands ? shellUsed(r, allCommands) : true) : toolUsed(r, scan);
        if (used) continue;
        findings.push({
          check: "unused",
          severity: "info",
          agent: scan.id,
          file: r.file,
          project: r.project,
          subject: redact(r.raw),
          message: `not used once in ${scan.usage.sessions} sessions`,
          rule: r,
          fixable: r.editable,
        });
      }
    }

    // private settings files that git would publish
    if (scan.id === "claude-code") {
      for (const file of scan.files) {
        if (!file.endsWith(path.join(".claude", "settings.local.json"))) continue;
        const state = ignoreOf(file);
        if (state === "ignored" || state === "not-a-repo") continue;
        const hasSecret = findings.some((f) => f.file === file && f.check === "secret-in-rule");
        const sev: Severity = state === "tracked" ? (hasSecret ? "critical" : "high") : state === "not-ignored" ? (hasSecret ? "critical" : "medium") : hasSecret ? "high" : "low";
        findings.push({
          check: "local-settings-not-ignored",
          severity: sev,
          agent: scan.id,
          file,
          project: path.dirname(path.dirname(file)),
          subject: ".claude/settings.local.json",
          message:
            state === "tracked"
              ? "is committed to git — every push publishes your approved commands"
              : state === "not-ignored"
                ? "is not git-ignored — the next `git add .` commits it"
                : "is ignored only by your global gitignore; on another machine or for a teammate it gets committed",
          suggestion: state === "tracked" ? "git rm --cached .claude/settings.local.json, then add it to .gitignore" : "add `.claude/settings.local.json` to the repo's .gitignore (perm-slim fix does this)",
          fixable: state !== "tracked",
        });
      }
    }
  }

  return findings.sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
}

/** does rule `a` apply everywhere `b` applies? */
function applies(a: Rule, b: Rule): boolean {
  if (a.scope === "user") return true;
  return a.project !== undefined && a.project === b.project;
}

function shellUsed(r: Rule, all: [string, string[]][]): boolean {
  for (const [cwd, cmds] of all) {
    if (r.scope !== "user" && r.project && cwd && !isInside(cwd, r.project)) continue;
    for (const cmd of cmds) {
      if (matchesCommand(r.pattern, cmd.trim())) return true;
      for (const part of splitCommand(cmd)) if (matchesCommand(r.pattern, part)) return true;
    }
  }
  return false;
}

function toolUsed(r: Rule, scan: AgentScan): boolean {
  // path-scoped rules (Read(./src/**), Edit(...)) are not checked: usage is unknowable from names alone
  if (r.pattern !== undefined && !/^domain:/.test(r.pattern) && !r.tool.startsWith("Skill")) return true;
  const want = r.pattern === undefined ? r.tool : `${r.tool}(${r.pattern})`;
  for (const [cwd, tools] of scan.usage.tools) {
    if (r.scope !== "user" && r.project && cwd && !isInside(cwd, r.project)) continue;
    if (tools.some((t) => t === want || (r.pattern === undefined && t.startsWith(r.tool + "(")) || (r.tool.endsWith("__*") && t.startsWith(r.tool.slice(0, -1))))) return true;
  }
  // mcp__server (whole server) rules
  if (r.tool.startsWith("mcp__") && r.tool.split("__").length === 2) {
    for (const tools of scan.usage.tools.values()) if (tools.some((t) => t.startsWith(r.tool + "__"))) return true;
  }
  return false;
}

function isInside(child: string, parent: string): boolean {
  const rel = path.relative(parent, child);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function display(r: Rule, glob: string): string {
  switch (r.agent) {
    case "claude-code":
      return `Bash(${glob})`;
    case "cursor":
      return `Shell(${glob.replace(/ \*$/, "")})`;
    case "gemini-cli":
      return `run_shell_command(${glob.replace(/ \*$/, "")})`;
    case "codex":
      return `prefix_rule(pattern=${JSON.stringify(glob.replace(/ \*$/, "").split(" "))})`;
    default:
      return glob;
  }
}

function yoloSuggestion(agent: string): string {
  switch (agent) {
    case "claude-code":
      return "use defaultMode \"acceptEdits\" or Auto Mode plus a short allow-list; keep bypass for throwaway containers";
    case "codex":
      return "use approval_policy = \"on-request\" with sandbox_mode = \"workspace-write\"; keep full access for disposable VMs";
    case "gemini-cli":
      return "use the default approval mode plus a tools.allowed list; trust only MCP servers you wrote";
    case "opencode":
      return "set permission.bash to { \"git status *\": \"allow\", \"*\": \"ask\" }";
    default:
      return "re-enable approvals outside disposable sandboxes";
  }
}

function riskSuggestion(check: string, examples: string[]): string {
  switch (check) {
    case "allow-everything":
      return "replace with the handful of commands you actually approve (perm-slim shows the unused ones)";
    case "arbitrary-code":
      return "pin the script or module (e.g. `python -m pytest *`, `node scripts/build.mjs`) instead of the interpreter";
    case "network-exfil":
      return "allow specific hosts via WebFetch(domain:…) or pin the exact URL";
    default:
      if (examples.some((e) => /^(?:rm|del|Remove-Item|dd)\b/.test(e))) return "allow exact targets (e.g. `rm -rf ./dist`) and let the agent ask for the rest";
      return "allow the safe subcommands (`git status *`, `git diff *`, `git push origin *`) instead of the whole tool";
  }
}

export function score(findings: Finding[]): { score: number; grade: string } {
  const weight: Record<Severity, number> = { critical: 25, high: 12, medium: 5, low: 1, info: 0 };
  let low = 0;
  let penalty = 0;
  for (const f of findings) {
    if (f.severity === "low") low += 1;
    else penalty += weight[f.severity];
  }
  penalty += Math.min(low, 15);
  const s = Math.max(0, 100 - penalty);
  return { score: s, grade: grade(s) };
}

/**
 * Headline score: mean of the agents that have any config, capped below 50
 * while a critical finding exists anywhere — one leaked key outweighs any
 * number of tidy agents.
 */
export function overallScore(scans: AgentScan[], findings: Finding[]): { score: number; grade: string } {
  const scored = scans.filter((a) => a.detected && (a.files.length || findings.some((f) => f.agent === a.id)));
  if (!scored.length) return { score: 100, grade: "A" };
  let s = Math.round(scored.reduce((n, a) => n + score(findings.filter((f) => f.agent === a.id)).score, 0) / scored.length);
  if (findings.some((f) => f.severity === "critical")) s = Math.min(s, 49);
  return { score: s, grade: grade(s) };
}

export function grade(s: number): string {
  return s >= 90 ? "A" : s >= 80 ? "B" : s >= 70 ? "C" : s >= 60 ? "D" : "F";
}
