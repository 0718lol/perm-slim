---
name: perm-slim
description: Audit and slim down AI coding agent permission rules (Claude Code settings.local.json, Codex approval/sandbox, Gemini tools.allowed, Cursor CLI, opencode). Use when the user asks whether their agent permissions are safe, mentions "don't ask again" leaks, YOLO/bypass modes, or wants to clean up allow-lists.
---

# perm-slim

Run `npx -y perm-slim` from the project root. It reads local agent configs only and makes no network requests.

## Order of operations

1. **Scan**: `npx -y perm-slim` (add `--root ~/code` to sweep every project). Read the findings top-down; they are sorted by severity.
2. **Secrets first**: any `secret-in-rule` / `secret-in-config` finding means a credential sits in plain text. Tell the user to **rotate it**. Removing the rule alone does not help if the file was ever pushed.
3. **Preview**: `npx -y perm-slim fix` is a dry run. Show the user the list before changing anything.
4. **Apply only with consent**: `npx -y perm-slim fix --apply` backs up every touched file to `~/.perm-slim/backups/` and can be undone with `npx -y perm-slim restore --apply`.
5. **Prevent recurrence**: `npx -y perm-slim guard --install` adds a pre-commit hook that blocks staged agent configs with secrets and any `.claude/settings.local.json`.

## Interpreting findings

- `yolo-mode`, `allow-everything`, `arbitrary-code`, `network-exfil`, `destructive`: these are decisions for the user. Explain the risk and the suggested narrower rule. Never widen or remove them on your own.
- `redundant`, `duplicate`, `one-off`: safe to remove. `fix` handles them.
- `unused`: removed only with `--include-unused`. It is evidence-gated: it needs at least 5 sessions in the window.
- Never print or copy unmasked secret values. perm-slim output is already masked (`sk-8d…(51)`); keep it that way.
