/**
 * A small TOML subset parser — enough for Codex's config.toml: tables,
 * dotted/quoted keys, strings, numbers, booleans, (multi-line) arrays and
 * inline tables. Unknown syntax is skipped, never thrown on: perm-slim must
 * keep scanning even when a config uses something exotic.
 */
export type TomlValue = string | number | boolean | TomlValue[] | { [k: string]: TomlValue };
export type TomlTable = { [k: string]: TomlValue };

export function parseToml(text: string): TomlTable {
  const root: TomlTable = {};
  let current: TomlTable = root;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    let line = stripComment(lines[i]).trim();
    if (!line) continue;
    const arrayTable = /^\[\[(.+)\]\]$/.exec(line);
    if (arrayTable) {
      const keys = splitKey(arrayTable[1]);
      const parent = ensureTable(root, keys.slice(0, -1));
      const last = keys[keys.length - 1];
      const arr = Array.isArray(parent[last]) ? (parent[last] as TomlValue[]) : [];
      const t: TomlTable = {};
      arr.push(t);
      parent[last] = arr;
      current = t;
      continue;
    }
    const table = /^\[(.+)\]$/.exec(line);
    if (table) {
      current = ensureTable(root, splitKey(table[1]));
      continue;
    }
    const eq = findEquals(line);
    if (eq < 0) continue;
    const keys = splitKey(line.slice(0, eq));
    let raw = line.slice(eq + 1).trim();
    // multi-line arrays / triple-quoted strings
    if (raw.startsWith('"""') || raw.startsWith("'''")) {
      const q = raw.slice(0, 3);
      let body = raw.slice(3);
      while (!body.includes(q) && i + 1 < lines.length) body += "\n" + lines[++i];
      const end = body.indexOf(q);
      setPath(current, keys, body.slice(0, end < 0 ? undefined : end).replace(/^\n/, ""));
      continue;
    }
    while (raw.startsWith("[") && !balanced(raw) && i + 1 < lines.length) raw += " " + stripComment(lines[++i]).trim();
    try {
      setPath(current, keys, parseValue(raw).value);
    } catch {
      /* skip unparseable value */
    }
  }
  return root;
}

function stripComment(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === "\\" && quote === '"') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "#") return line.slice(0, i);
  }
  return line;
}

function balanced(s: string): boolean {
  let depth = 0;
  let quote: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) {
      if (c === "\\" && quote === '"') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "[" || c === "{") depth++;
    else if (c === "]" || c === "}") depth--;
  }
  return depth <= 0;
}

function findEquals(line: string): number {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "=") return i;
  }
  return -1;
}

export function splitKey(key: string): string[] {
  const out: string[] = [];
  const re = /\s*(?:"((?:[^"\\]|\\.)*)"|'([^']*)'|([A-Za-z0-9_\-]+))\s*(?:\.|$)/gy;
  let m: RegExpExecArray | null;
  while ((m = re.exec(key.trim())) && m[0].length) out.push(m[1] !== undefined ? unescape(m[1]) : (m[2] ?? m[3]));
  return out.length ? out : [key.trim()];
}

function ensureTable(root: TomlTable, keys: string[]): TomlTable {
  let t = root;
  for (const k of keys) {
    const next = t[k];
    if (Array.isArray(next)) {
      const last = next[next.length - 1];
      t = (typeof last === "object" && last && !Array.isArray(last) ? last : {}) as TomlTable;
    } else if (typeof next === "object" && next) t = next as TomlTable;
    else {
      const created: TomlTable = {};
      t[k] = created;
      t = created;
    }
  }
  return t;
}

function setPath(t: TomlTable, keys: string[], v: TomlValue) {
  ensureTable(t, keys.slice(0, -1))[keys[keys.length - 1]] = v;
}

function unescape(s: string): string {
  return s.replace(/\\(["\\nrt]|u[0-9a-fA-F]{4})/g, (_, e: string) =>
    e === "n" ? "\n" : e === "r" ? "\r" : e === "t" ? "\t" : e.startsWith("u") ? String.fromCharCode(parseInt(e.slice(1), 16)) : e,
  );
}

function parseValue(s: string): { value: TomlValue; rest: string } {
  s = s.trimStart();
  if (s.startsWith('"')) {
    let j = 1;
    while (j < s.length && s[j] !== '"') j += s[j] === "\\" ? 2 : 1;
    return { value: unescape(s.slice(1, j)), rest: s.slice(j + 1) };
  }
  if (s.startsWith("'")) {
    const j = s.indexOf("'", 1);
    return { value: s.slice(1, j), rest: s.slice(j + 1) };
  }
  if (s.startsWith("[")) {
    const arr: TomlValue[] = [];
    let rest = s.slice(1).trimStart();
    while (rest && !rest.startsWith("]")) {
      const r = parseValue(rest);
      arr.push(r.value);
      rest = r.rest.trimStart().replace(/^,/, "").trimStart();
    }
    return { value: arr, rest: rest.slice(1) };
  }
  if (s.startsWith("{")) {
    const obj: TomlTable = {};
    let rest = s.slice(1).trimStart();
    while (rest && !rest.startsWith("}")) {
      const eq = findEquals(rest);
      if (eq < 0) break;
      const keys = splitKey(rest.slice(0, eq));
      const r = parseValue(rest.slice(eq + 1));
      setPath(obj, keys, r.value);
      rest = r.rest.trimStart().replace(/^,/, "").trimStart();
    }
    return { value: obj, rest: rest.slice(1) };
  }
  const m = /^[^,\]}\s]+/.exec(s);
  const tok = m ? m[0] : "";
  const rest = s.slice(tok.length);
  if (tok === "true") return { value: true, rest };
  if (tok === "false") return { value: false, rest };
  const num = Number(tok.replace(/_/g, ""));
  return { value: Number.isNaN(num) ? tok : num, rest };
}
