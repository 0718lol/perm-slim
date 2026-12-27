export type AgentId = "claude-code" | "codex" | "gemini-cli" | "cursor" | "opencode";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

/** Where a config file lives: user-wide, shared project file, or private project file. */
export type Scope = "user" | "project" | "local";

/** A single permission rule as the agent stores it. */
export interface Rule {
  agent: AgentId;
  /** the rule exactly as written in the file, e.g. `Bash(npm run *)` */
  raw: string;
  /** allow / ask / deny */
  decision: "allow" | "ask" | "deny";
  /** tool family: Bash, Read, WebFetch, mcp__x__y, shell, ... */
  tool: string;
  /** the specifier inside the parentheses, if any (`npm run *`); undefined = whole tool */
  pattern?: string;
  /** file the rule was read from */
  file: string;
  scope: Scope;
  /** project directory the file belongs to (absent for user scope) */
  project?: string;
  /** JSON path / locator used by fix to remove the rule (e.g. ["permissions","allow"]) */
  locator: Locator;
  /** whether perm-slim knows how to rewrite this file safely */
  editable: boolean;
}

export type Locator =
  | { kind: "json-array"; path: string[]; index: number }
  | { kind: "json-key"; path: string[]; key: string }
  | { kind: "none" };

/** A setting that weakens the approval flow, e.g. bypassPermissions / approval_policy=never. */
export interface ModeSetting {
  agent: AgentId;
  key: string;
  value: string;
  file: string;
  scope: Scope;
  project?: string;
  severity: Severity;
  why: string;
}

/** A literal secret found in a config value (MCP env, headers, settings env). */
export interface ConfigSecret {
  agent: AgentId;
  where: string;
  kind: string;
  preview: string;
  file: string;
  scope: Scope;
  project?: string;
}

/** Shell commands the agent actually ran, used for unused-rule detection. */
export interface UsageData {
  available: boolean;
  /** number of sessions inside the window */
  sessions: number;
  /** commands keyed by project dir ("" = unknown project) */
  commands: Map<string, string[]>;
  /** other tool invocations, e.g. "WebSearch", "mcp__ide__getDiagnostics", "WebFetch(domain:x)" */
  tools: Map<string, string[]>;
}

export interface AgentScan {
  id: AgentId;
  name: string;
  detected: boolean;
  files: string[];
  rules: Rule[];
  modes: ModeSetting[];
  secrets: ConfigSecret[];
  usage: UsageData;
  notes: string[];
}

export type CheckId =
  | "secret-in-rule"
  | "secret-in-config"
  | "local-settings-not-ignored"
  | "yolo-mode"
  | "allow-everything"
  | "arbitrary-code"
  | "network-exfil"
  | "destructive"
  | "redundant"
  | "duplicate"
  | "one-off"
  | "unused";

export interface Finding {
  check: CheckId;
  severity: Severity;
  agent: AgentId;
  file: string;
  project?: string;
  /** short, already secret-masked subject (a rule or a key) */
  subject: string;
  message: string;
  suggestion?: string;
  /** rule this finding is about (fixable findings only) */
  rule?: Rule;
  /** fix can resolve it automatically */
  fixable: boolean;
}

export interface Report {
  version: string;
  generatedAt: string;
  days: number;
  agents: AgentScan[];
  findings: Finding[];
  score: number;
  grade: string;
  ruleCount: number;
}
