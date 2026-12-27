/**
 * Secret detection tuned for permission rules and agent configs.
 *
 * Rules written by "Yes, and don't ask again" are whole shell commands, so the
 * secrets in them rarely look like a bare provider token: they hide in
 * `PGPASSWORD=…`, `-H "Authorization: Bearer …"`, `mysql -pHunter2`,
 * `postgres://user:pass@host`. Provider prefixes alone miss a big share of
 * those, which is why generic scanners missed ~19% of the leaked files.
 *
 * Every match is reported masked; the raw value never leaves this module
 * except through `redact()`.
 */

export interface SecretHit {
  kind: string;
  /** offsets of the secret value inside the scanned text */
  start: number;
  end: number;
  value: string;
}

interface Pattern {
  kind: string;
  re: RegExp;
  /** capture group holding the secret value (default 0 = whole match) */
  group?: number;
}

const PROVIDER: Pattern[] = [
  { kind: "anthropic-key", re: /(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}/g },
  // openai and the many OpenAI-compatible proxies (sk-xxxxxxxx…); must contain a digit to skip words like risk-assessment-…
  { kind: "openai-key", re: /(?<![A-Za-z0-9])sk-(?:proj-|svcacct-|admin-)?(?=[A-Za-z_-]*[0-9])[A-Za-z0-9_-]{20,}/g },
  { kind: "github-token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/g },
  { kind: "gitlab-token", re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { kind: "aws-access-key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { kind: "google-api-key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { kind: "slack-token", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { kind: "slack-webhook", re: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]+/g },
  { kind: "stripe-key", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g },
  { kind: "npm-token", re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { kind: "huggingface-token", re: /\bhf_[A-Za-z0-9]{30,}\b/g },
  { kind: "jwt", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
  { kind: "private-key", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g },
];

const CONTEXTUAL: Pattern[] = [
  // Authorization: Bearer xxx / Basic xxx / x-api-key: xxx (inside -H "..." or not)
  { kind: "auth-header", re: /\b(?:authorization|proxy-authorization)\s*[:=]\s*(?:bearer|basic|token)\s+([^\s"'\\)]{8,})/gi, group: 1 },
  { kind: "auth-header", re: /\b(?:x-api-key|api-key|x-auth-token|private-token|x-access-token)\s*[:=]\s*([^\s"'\\)]{8,})/gi, group: 1 },
  { kind: "bearer-token", re: /\bBearer\s+([A-Za-z0-9._~+/=-]{16,})/g, group: 1 },
  // URL credentials: scheme://user:pass@host
  { kind: "url-credentials", re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@"']+:([^\s@/"']{3,})@/gi, group: 1 },
  // env-style assignment: PGPASSWORD=…, OPENAI_API_KEY=…, DB_PASS="…"
  {
    kind: "env-assignment",
    re: /\b[A-Z0-9_]*(?:PASSWORD|PASSWD|PASS|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?|AUTH)[A-Z0-9_]*\s*=\s*["']?([^\s"';&|)]{6,})/g,
    group: 1,
  },
  // CLI flags: --password foo, --token=foo, --api-key foo
  {
    kind: "cli-flag",
    re: /--(?:password|passwd|token|api-key|apikey|secret|access-token|auth-token)(?:=|\s+)["']?([^\s"';&|)]{6,})/gi,
    group: 1,
  },
  // mysql -pSECRET (no space)
  { kind: "mysql-password", re: /\bmysql(?:dump|admin)?\b[^|;&]*?\s-p([^\s"';&|)-][^\s"';&|)]{3,})/g, group: 1 },
  // ?api_key=… / &token=… in URLs
  { kind: "url-query-secret", re: /[?&](?:api[_-]?key|apikey|token|access_token|auth|key|secret|password)=([^&\s"'#)]{8,})/gi, group: 1 },
  // sshpass -p secret
  { kind: "sshpass", re: /\bsshpass\s+-p\s*["']?([^\s"';&|)]{3,})/g, group: 1 },
];

const PLACEHOLDER = /^(?:\$|%|\*|<|\{|\[)|^(?:x+|your[_-].*|changeme|example|placeholder|redacted|dummy|test|null|none|true|false|undefined|\.\.\.)$/i;

/** Values that point at a secret rather than containing one: $VAR, ${VAR}, <token>, ***, file paths. */
export function isPlaceholder(value: string): boolean {
  const v = value.replace(/^["']|["']$/g, "");
  if (v.length < 3) return true;
  if (PLACEHOLDER.test(v)) return true;
  if (/^(?:\.{0,2}\/|~\/|[A-Za-z]:[\\/])/.test(v)) return true; // a path, e.g. --password-file style
  if (/^(?:op|vault|env|keychain|secret):/i.test(v)) return true;
  return false;
}

export function findSecrets(text: string): SecretHit[] {
  const hits: SecretHit[] = [];
  const taken: Array<[number, number]> = [];
  const overlaps = (s: number, e: number) => taken.some(([a, b]) => s < b && e > a);

  for (const p of [...PROVIDER, ...CONTEXTUAL]) {
    p.re.lastIndex = 0;
    for (const m of text.matchAll(p.re)) {
      const value = p.group ? m[p.group] : m[0];
      if (!value) continue;
      const start = (m.index ?? 0) + (p.group ? m[0].indexOf(value) : 0);
      const end = start + value.length;
      if (overlaps(start, end)) continue;
      if (p.kind !== "private-key" && isPlaceholder(value)) continue;
      // contextual matches need some randomness; a word like "postgres" is not a password
      if (CONTEXTUAL.includes(p) && !looksSecretish(value)) continue;
      hits.push({ kind: p.kind, start, end, value });
      taken.push([start, end]);
    }
  }
  return hits.sort((a, b) => a.start - b.start);
}

/** Cheap randomness check for contextual matches. */
export function looksSecretish(value: string): boolean {
  if (value.length >= 20) return true;
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(value)).length;
  return classes >= 2 || value.length >= 12;
}

/** `sk-8d8e…(51)` — enough to recognise your own key, useless to anyone else. */
export function mask(value: string): string {
  const head = value.length > 12 ? value.slice(0, 4) : value.slice(0, 1);
  return `${head}…(${value.length})`;
}

/** Replace every secret in `text` with its mask. */
export function redact(text: string): string {
  const hits = findSecrets(text);
  let out = "";
  let pos = 0;
  for (const h of hits) {
    out += text.slice(pos, h.start) + mask(h.value);
    pos = h.end;
  }
  return out + text.slice(pos);
}

/** Key names whose literal values are secrets in MCP env / headers. */
export const SECRET_KEY_NAME = /(?:pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth)/i;
