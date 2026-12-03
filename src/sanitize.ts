/**
 * Everything that comes from a third party (skill names, descriptions, audit
 * summaries, file excerpts, even the reviewer model's summary) passes through
 * here before it is returned to the calling agent. This does not make the
 * text trustworthy; it removes the tricks that hide content from humans
 * (ANSI escapes, bidi overrides, zero-width, filler, variation-selector and
 * tag characters) and bounds the length so a hostile string cannot flood the
 * agent's context.
 */

// C0/C1 controls except \t \n, plus DEL.
const CONTROL = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/g;
const ANSI = /\u001B\[[0-?]*[ -/]*[@-~]|\u001B\][^\u0007]*(\u0007|\u001B\\)/g;
// Zero-width and bidi controls, BOM, word joiner, soft hyphen, combining grapheme joiner, Arabic letter mark,
// line/paragraph separators, blank-rendering fillers, variation selectors (U+FE00-FE0F, U+E0100-E01EF)
// and tag characters (U+E0000-E007F).
export const INVISIBLE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u00AD\u180E\u034F\u061C\u115F\u1160\u3164\uFFA0\u2800\u2028\u2029\uFE00-\uFE0F]|\uDB40[\uDC00-\uDC7F\uDD00-\uDDEF]/g;
/** The invisibles that render as a gap: they separate words, so they become a space instead of vanishing. */
const BLANK = /[\u115F\u1160\u3164\uFFA0\u2800\u2028\u2029]/g;
const INVISIBLE_RUN = new RegExp(`(?:${INVISIBLE.source})+`, "g");
const PICTO = /[\p{Extended_Pictographic}\p{Emoji_Modifier}]/u;
const EMOJI_BASE = /\p{Emoji}/u; // includes the keycap bases 0-9 # *
const VS_BASE = /[\p{Extended_Pictographic}\p{Script=Han}]/u;
const BLACK_FLAG = "\u{1F3F4}";
/** A run of this many variation selectors carries data (about a byte each); nothing legitimate does that. */
const VS_SMUGGLE_RUN = 8;

/** Text as the rules should match it: invisible characters removed, blank-looking ones turned into spaces. */
export function stripInvisible(s: string): string {
  return s.replace(BLANK, " ").replace(INVISIBLE, "");
}

export function sanitize(text: unknown, maxLen = 300): string {
  if (text === null || text === undefined) return "";
  let s = stripInvisible(String(text).replace(ANSI, "").replace(CONTROL, ""));
  s = s.replace(/\s+/g, " ").trim();
  if (s.length > maxLen) s = s.slice(0, maxLen - 1) + "…";
  return s;
}

const isTag = (cp: number): boolean => cp >= 0xe0000 && cp <= 0xe007f;
const isVs = (cp: number): boolean => (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
const isBidi = (cp: number): boolean => (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
/** Tag letters and digits: all a subdivision-flag sequence may contain before its cancel tag. */
const isFlagTag = (cp: number): boolean => (cp >= 0xe0061 && cp <= 0xe007a) || (cp >= 0xe0030 && cp <= 0xe0039);

export interface InvisibleScan {
  /** Suspicious invisible code points, e.g. "U+202E". Ordinary emoji sequences are not listed. */
  codePoints: string[];
  /** Bidi controls, tag characters, or a variation-selector run long enough to carry data. */
  severe: boolean;
  /** Text spelled out in tag characters (code point - 0xE0000), one entry per run, with its offset in the input. Untrusted. */
  decoded: { text: string; index: number }[];
}

/**
 * Find invisible characters that have no business being there. Left alone, because
 * any README with emoji has them: U+200D joining two pictographs (woman + laptop),
 * a single variation selector after an emoji, keycap or CJK base, and the tag
 * sequence of a subdivision flag (black flag + "gbeng" + cancel).
 */
export function scanInvisible(text: string): InvisibleScan {
  const found = new Set<string>();
  const decoded: InvisibleScan["decoded"] = [];
  let severe = false;
  for (const m of text.matchAll(INVISIBLE_RUN)) {
    const run = m[0];
    const at = m.index ?? 0;
    const prev = [...text.slice(Math.max(0, at - 2), at)].pop() ?? "";
    const nextCp = text.codePointAt(at + run.length);
    const next = nextCp === undefined ? "" : String.fromCodePoint(nextCp);
    const cps = [...run].map((c) => c.codePointAt(0)!);
    const first = cps[0]!;

    // ZWJ emoji sequence, with or without an emoji-presentation selector before the joiner.
    if (/^\uFE0F?\u200D$/.test(run) && PICTO.test(prev) && PICTO.test(next)) continue;
    // One selector on a base that takes one: emoji/text presentation, or a CJK variant.
    if (cps.length === 1 && first >= 0xfe00 && first <= 0xfe0f && (VS_BASE.test(prev) || (first >= 0xfe0e && EMOJI_BASE.test(prev)))) continue;
    // Subdivision flag (England, Scotland, Wales, ...).
    if (prev === BLACK_FLAG && cps.length >= 3 && cps.length <= 8 && cps.at(-1) === 0xe007f && cps.slice(0, -1).every(isFlagTag)) continue;

    let vsRun = 0;
    let tagText = "";
    for (const cp of cps) {
      found.add("U+" + cp.toString(16).toUpperCase().padStart(4, "0"));
      vsRun = isVs(cp) ? vsRun + 1 : 0;
      if (isBidi(cp) || isTag(cp) || vsRun >= VS_SMUGGLE_RUN) severe = true;
      // Printable ASCII and newline; the language tag and cancel tag spell nothing.
      if ((cp >= 0xe0020 && cp <= 0xe007e) || cp === 0xe000a) tagText += String.fromCharCode(cp - 0xe0000);
    }
    if (tagText) decoded.push({ text: tagText, index: at });
  }
  return { codePoints: [...found], severe, decoded };
}

/** Describe suspicious invisible characters found in a string as code points, e.g. "U+202E". */
export function describeInvisible(text: string): string[] {
  return scanInvisible(text).codePoints;
}
