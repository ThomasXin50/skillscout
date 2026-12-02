/**
 * Everything that comes from a third party (skill names, descriptions, audit
 * summaries, file excerpts, even the reviewer model's summary) passes through
 * here before it is returned to the calling agent. This does not make the
 * text trustworthy; it removes the tricks that hide content from humans
 * (ANSI escapes, bidi overrides, zero-width and tag characters) and bounds
 * the length so a hostile string cannot flood the agent's context.
 */

// C0/C1 controls except \t \n, plus DEL.
const CONTROL = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/g;
const ANSI = /\u001B\[[0-?]*[ -/]*[@-~]|\u001B\][^\u0007]*(\u0007|\u001B\\)/g;
// Zero-width, bidi controls, BOM, word joiner etc.
export const INVISIBLE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u00AD\u180E]|\uDB40[\uDC00-\uDC7F]/g;

export function sanitize(text: unknown, maxLen = 300): string {
  if (text === null || text === undefined) return "";
  let s = String(text).replace(ANSI, "").replace(CONTROL, "").replace(INVISIBLE, "");
  s = s.replace(/\s+/g, " ").trim();
  if (s.length > maxLen) s = s.slice(0, maxLen - 1) + "…";
  return s;
}

/** Describe invisible characters found in a string as code points, e.g. "U+202E". */
export function describeInvisible(text: string): string[] {
  const found = new Set<string>();
  for (const m of text.matchAll(INVISIBLE)) {
    const cp = m[0].codePointAt(0)!;
    found.add("U+" + cp.toString(16).toUpperCase().padStart(4, "0"));
  }
  return [...found];
}
