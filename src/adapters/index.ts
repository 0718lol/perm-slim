import type { Adapter } from "./common.ts";
import { claudeCode } from "./claude-code.ts";
import { codex } from "./codex.ts";
import { cursor } from "./cursor.ts";
import { geminiCli } from "./gemini-cli.ts";
import { opencode } from "./opencode.ts";

export const ADAPTERS: Adapter[] = [claudeCode, codex, geminiCli, cursor, opencode];
export type { Adapter, ScanContext } from "./common.ts";
