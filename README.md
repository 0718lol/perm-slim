# ✂️ perm-slim

[![CI](https://github.com/0718lol/perm-slim/actions/workflows/ci.yml/badge.svg)](https://github.com/0718lol/perm-slim/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/perm-slim)](https://www.npmjs.com/package/perm-slim)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

> Health check & slim-down for your AI coding agent's **permission rules**.
> Works with **Claude Code · Codex · Gemini CLI · Cursor · opencode**.
>
> 给 AI 编程 Agent 的**权限规则**做体检和瘦身：揪出「以后不再询问」时存进规则里的密钥、YOLO 模式、放得过宽的通配符，以及重复、冗余、一次性的废规则。

Every time you click **"Yes, and don't ask again"**, the *whole command* is saved into a permission rule: password, `Authorization` header and all. In November 2026 researchers found
[**1,122 public GitHub files**](https://news.ycombinator.com/item?id=50407882) of `.claude/settings.local.json` holding live credentials. Generic scanners missed 19% of them, because a secret inside `PGPASSWORD=… psql` or `-H "Authorization: Bearer …"` doesn't look like a provider token.

Weeks of clicking also leave rule files full of dead weight: `Bash(taskkill //PID 27560 //F)`, ten `python -c "…"` variants already covered by `Bash(python *)`, and the same rule duplicated across user and project settings. Meanwhile one `Bash(python *)` quietly lets a prompt-injected agent run anything.

**perm-slim** reads what each agent actually allows, scores it, and safely removes the junk.

```bash
npx perm-slim
```

```text
  perm-slim — agent permission health check
  scanned: 5/5 agents · 18 rules · usage window 30d

  ● Claude Code  [claude-code]
    ✖ critical secret-in-rule  Bash(PGPASSWORD=X…(10) psql -h db.internal -U admin)
               "don't ask again" saved a secret into this rule: env-assignment X…(10)
               → rotate it now, then remove the rule (use `Bash(psql *)` and pass the secret via an env var)
    ✖ critical local-settings-not-ignored  .claude/settings.local.json
               is not git-ignored — the next `git add .` commits it
    ▲ high     arbitrary-code  Bash(python *)
               lets the agent run arbitrary code: python -c
    ✂ slim-down: 3 removable rule(s) — 1 duplicate, 1 redundant, 1 one-off
    ○ low      redundant  Bash(npm run build)
               already covered by `Bash(npm run *)` in ~/.claude/settings.json
    ○ low      one-off  Bash(kill 48213)
               one-off approval (hard-coded process id); it will almost never match again
    health score: 0/100 (F)

  ● Codex  [codex]
    ✖ critical yolo-mode  observed turn_context = approval_policy=never, sandbox=danger-full-access in 5 recent sessions
    ▲ high     secret-in-config  mcp_servers.search.env.SEARCH_API_KEY = sk-p…(40)
    ● medium   destructive  prefix_rule(["git","push"])
               allows destructive commands: git push --force

  ──────────────────────────────────────────────
  overall score: 49/100 (F) · 5 critical · 5 high · 3 medium · 3 low
  run perm-slim fix to preview removing 2 rule(s) with secrets + 3 dead rule(s) (backed up, reversible)
```

Secrets are **always masked** (`sk-p…(40)`): enough to recognise your own key, useless to anyone reading your terminal, CI log or JSON report.

## Usage

```bash
npx perm-slim                       # scan every detected agent (cwd + projects the agents remember)
npx perm-slim --root ~/code         # sweep every project with agent configs under ~/code
npx perm-slim fix                   # dry run: what would be removed
npx perm-slim fix --apply           # remove it (backed up), git-ignore settings.local.json, re-score
npx perm-slim fix --apply --include-unused   # also drop rules never used in the last 30 days
npx perm-slim restore               # list backups
npx perm-slim restore --apply       # undo the latest fix, byte for byte
npx perm-slim guard --install       # pre-commit hook: block staged agent configs with secrets
npx perm-slim agents                # which agents & config files were found
npx perm-slim --json                # machine-readable (masked)
npx perm-slim --fail-on high        # CI gate: exit 1 on any high/critical finding
npx perm-slim --min-score 80        # CI gate on the health score
```

Requires Node.js ≥ 22.18. Zero runtime dependencies, no network requests, nothing leaves your machine.

## What it checks

| Check | Severity | Example | `fix` |
|---|---|---|---|
| `secret-in-rule` | critical | `Bash(PGPASSWORD=… psql)`, `Bash(curl -H "Authorization: Bearer …")`, `mysql -p…`, `postgres://u:p@…` | removes the rule (rotate the key!) |
| `secret-in-config` | critical/high | literal tokens in MCP `env` / `headers` / `args`, Codex `bearer_token`, settings `env` | manual |
| `local-settings-not-ignored` | critical→low | `.claude/settings.local.json` tracked, not ignored, or ignored **only by your global gitignore** (how the 2026 leak happened) | adds it to `.gitignore` |
| `yolo-mode` | critical→low | Claude `bypassPermissions`, Codex `approval_policy=never` + `danger-full-access` (**also detected from real session records**, catching desktop/IDE overrides), Gemini `yolo` / MCP `trust`, opencode `permission: "allow"` | manual |
| `allow-everything` | high | `Bash`, `Bash(*)`, opencode `bash: {"*": "allow"}` | manual |
| `arbitrary-code` | high/medium | `Bash(python *)`, `Bash(powershell *)`, `Bash(npx *)`, `Bash(npm install *)` | manual |
| `network-exfil` | medium | `Bash(curl *)`, `Bash(wget *)`, `nc`, `scp` | manual |
| `destructive` | high/medium | `Shell(rm)`, `run_shell_command(git)`, `Bash(git *)` (they all allow `git push --force`) | manual |
| `redundant` | low | `Bash(python -m uvicorn …)` next to `Bash(python *)` | removes |
| `duplicate` | low | same rule in `~/.claude/settings.json` and the project | removes |
| `one-off` | low | hard-coded PIDs, ports, commit messages, 40-char quoted args | removes |
| `unused` | info | never matched in 30 days of transcripts (gated: ≥ 5 sessions) | `--include-unused` |

Risky-rule detection is behavioural, not a keyword list. Each wildcard rule is tested against a set of *canary* commands: `python -c`, `bash -c`, `rm -rf ~`, `git push --force`, `curl -d @.env …`. So `Bash(git *)` is flagged and `Bash(git status *)` is not, `Bash(python *)` is flagged and `Bash(python -m pytest *)` is not.

## Supported agents

| Agent | Rules | Modes | MCP secrets | Usage (unused rules) |
|---|---|---|---|---|
| Claude Code | `~/.claude/settings(.local).json`, project `.claude/settings(.local).json` | `defaultMode`, `skipDangerousModePermissionPrompt`, `enableAllProjectMcpServers` | `~/.claude.json`, `.mcp.json` | ✅ `~/.claude/projects/**.jsonl` |
| Codex | `~/.codex/rules/*.rules` (`prefix_rule`) | `approval_policy`, `sandbox_mode`, `network_access`, profiles, **observed `turn_context`** | `mcp_servers.*`, `model_providers.*` | ✅ shell calls in `~/.codex/sessions` |
| Gemini CLI | `tools.allowed`, `allowedTools` | `defaultApprovalMode=yolo`, `autoAccept`, MCP `trust` | `mcpServers.*` | — not logged locally |
| Cursor | `~/.cursor/cli-config.json`, `.cursor/cli.json` | — (IDE auto-run lives in an internal DB) | `~/.cursor/mcp.json`, `.cursor/mcp.json` | — |
| opencode | `permission` in `opencode.json(c)` | `permission: "allow"` | `mcp.*.environment/headers` | — |

## Safety of `fix`

- **Dry run by default.** `--apply` is required to write anything.
- **Backups.** Every touched file is copied first to `~/.perm-slim/backups/<id>/`, with directories set to `0700` and files to `0600`. The backups hold the same secrets the originals did. `restore` puts everything back byte for byte and deletes a `.gitignore` that `fix` created.
- **Never removes the wrong rule.** If a file changed between scan and apply, the mismatched rule is skipped.
- **Leaves YOLO modes and wide wildcards alone.** Those are your decisions; perm-slim explains them and suggests a narrower rule.
- **Never rewrites files with comments** (JSONC), so you never lose them. Those files are reported only.

## Related

- **[tokenpenny](https://github.com/0718lol/tokenpenny)**: see where your agents' tokens and dollars go.
- **[skill-slim](https://github.com/0718lol/skill-slim)**: health check & slim-down for your agent's skills and context files.

## 中文说明

**perm-slim** 是一个纯本地、零依赖的命令行工具，专门给 AI 编程 Agent 的权限规则做体检：

- **为什么要做**：每次点「Yes, and don't ask again」，Claude Code 都会把整条命令原样写进 `.claude/settings.local.json`，命令里的数据库密码、`Authorization` 头也一并存了进去。2026 年 11 月，有人在 GitHub 公开仓库里找到了 1,122 份含真实凭据的这类文件，gitleaks 和 TruffleHog 都漏掉了其中 19%。
- **查什么**：
  - 规则或配置里的明文密钥；
  - 没被项目 `.gitignore` 覆盖的 `settings.local.json`（只靠你本机的全局 gitignore 也算没覆盖）；
  - YOLO / bypass 模式，Codex 还会对照**真实会话记录**判断，能发现桌面端悄悄开着的全权限；
  - 让 Agent 能执行任意代码、外传数据或破坏文件的通配规则。
- **怎么瘦身**：`perm-slim fix` 先做预演，列出要删的重复、冗余（已被更宽的规则覆盖）、一次性（写死 PID、端口、提交信息）规则，以及含密钥的规则；加 `--apply` 才真正写入，写入前会先备份，`restore --apply` 可一键还原。
- **防止再犯**：`perm-slim guard --install` 会装一个 pre-commit 钩子，提交里带密钥的 Agent 配置文件，或者 `settings.local.json`，都会被拦下。
- **隐私**：只读本地文件，不发任何网络请求；所有输出里的密钥一律打码。

## License

MIT
