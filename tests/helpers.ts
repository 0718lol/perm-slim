import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

/**
 * Fake tokens are assembled at runtime so the repo never contains strings
 * that GitHub push protection (or any scanner) would flag as real secrets.
 */
export const FAKE = {
  github: "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
  openai: "s" + "k-" + "proj-" + "9fQ2xLmZ7vB4nK8rT1wY6pD3sH5jC0aE",
  bearer: "eyJhbGciOi" + "Jabcd1234efgh5678ijkl",
  pg: "Xk9" + "#pq2LmZ",
};

export function write(file: string, content: string | object) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, typeof content === "string" ? content : JSON.stringify(content, null, 2) + "\n");
}

export function tmp(prefix = "perm-slim-"): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

/** A home directory with every supported agent configured badly in a known way. */
export function makeHome(): { home: string; proj: string } {
  const home = tmp();
  const proj = path.join(home, "work", "api");
  fs.mkdirSync(proj, { recursive: true });

  write(path.join(home, ".claude", "settings.json"), {
    permissions: { allow: ["Bash(git status)", "Bash(npm run *)", "WebSearch"], defaultMode: "acceptEdits" },
  });
  write(path.join(proj, ".claude", "settings.local.json"), {
    permissions: {
      allow: [
        `Bash(PGPASSWORD=${FAKE.pg} psql -h db.internal -U admin)`,
        `Bash(curl -H "Authorization: Bearer ${FAKE.bearer}" https://api.example.com/v1/me)`,
        "Bash(git status)",
        "Bash(npm run build)",
        "Bash(kill 48213)",
        "Bash(python *)",
        "Bash(make deploy)",
        "Bash(ls -la)",
      ],
    },
  });
  write(path.join(proj, ".mcp.json"), { mcpServers: { github: { command: "npx", args: ["-y", "gh-mcp"], env: { GITHUB_TOKEN: FAKE.github } } } });
  write(path.join(home, ".claude.json"), { projects: { [proj]: { mcpServers: {} } } });

  // five sessions that ran git status / npm run build / ls inside the project
  for (let i = 0; i < 5; i++) {
    const lines = ["git status", "npm run build", "ls -la && git status"].map((command) =>
      JSON.stringify({ type: "assistant", cwd: proj, message: { content: [{ type: "tool_use", name: "Bash", input: { command } }] } }),
    );
    lines.push(JSON.stringify({ type: "assistant", cwd: proj, message: { content: [{ type: "tool_use", name: "WebSearch", input: { query: "x" } }] } }));
    write(path.join(home, ".claude", "projects", "-work-api", `s${i}.jsonl`), lines.join("\n") + "\n");
  }

  write(
    path.join(home, ".codex", "config.toml"),
    [
      'approval_policy = "never"',
      'sandbox_mode = "danger-full-access"',
      "",
      "[mcp_servers.search]",
      'command = "npx"',
      'args = ["-y", "search-mcp"]',
      `env = { SEARCH_API_KEY = "${FAKE.openai}" }`,
      "",
      `[projects."${proj}"]`,
      'trust_level = "trusted"',
    ].join("\n"),
  );
  write(path.join(home, ".codex", "rules", "default.rules"), 'prefix_rule(pattern = ["git", ["status", "push"]], decision = "allow")\n');

  write(path.join(home, ".gemini", "settings.json"), {
    general: { defaultApprovalMode: "yolo" },
    tools: { allowed: ["run_shell_command(git)", "run_shell_command(ls)"] },
    mcpServers: { local: { command: "node", args: ["srv.js"], trust: true } },
  });
  write(path.join(home, ".cursor", "cli-config.json"), { permissions: { allow: ["Shell(rm)", "Read(**)"], deny: [] } });
  write(path.join(home, ".config", "opencode", "opencode.jsonc"), '{\n  // comment\n  "permission": { "bash": { "*": "allow" } },\n}\n');
  return { home, proj };
}
