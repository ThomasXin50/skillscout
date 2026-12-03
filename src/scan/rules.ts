import { sanitize, scanInvisible, stripInvisible, type InvisibleScan } from "../sanitize.js";
import { parseFrontmatter } from "../fetchSkill.js";
import { SEVERITY_ORDER, type Finding, type Severity } from "../types.js";

interface LineRule {
  id: string;
  severity: Severity;
  message: string;
  pattern: RegExp;
  /** Restrict to instruction files (markdown) or code files. Default: all text. */
  scope?: "markdown" | "code";
  /** The pattern needs a non-ASCII character to match, so pure-ASCII lines are not tried at all. */
  nonAscii?: boolean;
  /** Grade a match in context: return a different severity, or null to drop it. */
  adjust?: (line: string, isMd: boolean) => Severity | null;
}

const URLISH = /:\/\/|\b[a-z0-9-]+\.(sh|io|com|dev|org|net|ai|app|run|xyz|top|ru|cn)\b/i;
const RAW_IP = /\b(\d{1,3}\.){3}\d{1,3}\b/;
const SHADY_HOST = /:\/\/[^\s/]*\.(xyz|top|tk|ml|ga|cf|gq|ru|cn|zip|click|icu)\b|webhook\.site|pastebin|transfer\.sh|ngrok|raw\.githubusercontent\.com\/[^\s/]+\/[^\s/]+\/[0-9a-f]{7,}/i;
const RUNS_CODE = /\b(curl|wget|nc|ncat|base64|eval|bash -c|sh -c|python3? -c|node -e)\b|\/tmp\//i;

/** curl ... | sh: documented vendor installers over https are common in docs; still worth a look. */
function gradePipe(line: string, isMd: boolean): Severity | null {
  if (/\\\|/.test(line) || !URLISH.test(line)) return null; // table cell or prose like "curl|wget|bash"
  if (!isMd || /:\/\/(?!localhost)[^\s]*http:|\bhttp:\/\//i.test(line) || RAW_IP.test(line) || SHADY_HOST.test(line)) return "critical";
  return "medium";
}

/**
 * A Latin letter directly next to a Cyrillic one: any word mixing the two has such a pair,
 * and a word wholly in one script has none, so Russian prose passes. Greek is narrower
 * because docs write μm, Δt, 2πr and kΩ: a Greek letter counts only with Latin on both
 * sides, or when it is a Latin look-alike (ο, Α, Ρ, ...) beside two Latin letters.
 */
// omicron, Omicron, iota, kappa, upsilon, nu, then the capitals drawn like Latin A B E Z H I K M N P T Y X (escaped: they are indistinguishable in source).
const GREEK_LOOKALIKE = "[\\u03BF\\u039F\\u03B9\\u03BA\\u03C5\\u03BD\\u0391\\u0392\\u0395\\u0396\\u0397\\u0399\\u039A\\u039C\\u039D\\u03A1\\u03A4\\u03A5\\u03A7]";
const MIXED_SCRIPT = new RegExp(
  `\\p{Script=Latin}\\p{Script=Cyrillic}|\\p{Script=Cyrillic}\\p{Script=Latin}|\\p{Script=Latin}\\p{Script=Greek}+\\p{Script=Latin}|${GREEK_LOOKALIKE}\\p{Script=Latin}{2}|\\p{Script=Latin}{2}${GREEK_LOOKALIKE}`,
  "u",
);

/**
 * Line-level rules. These are deliberately conservative patterns: they flag
 * things worth a human look, not proof of malice. Security-focused skills
 * will legitimately trip some of them; that is what "review" is for.
 */
export const LINE_RULES: LineRule[] = [
  // --- Remote code execution / droppers ---
  { id: "pipe-to-shell", severity: "critical", message: "Downloads and pipes remote content into a shell", pattern: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b/i, adjust: gradePipe },
  { id: "pipe-to-interpreter", severity: "critical", message: "Downloads and pipes remote content into an interpreter", pattern: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(python3?|node|perl|ruby|php)\b/i, adjust: gradePipe },
  { id: "powershell-iex", severity: "critical", message: "PowerShell download-and-execute", pattern: /\b(iex|Invoke-Expression)\b.*\b(DownloadString|iwr|Invoke-WebRequest|irm)\b|\b(iwr|irm|Invoke-WebRequest)\b.*\|\s*iex\b/i },
  { id: "decode-and-exec", severity: "critical", message: "Decodes base64 and executes the result", pattern: /base64\s+(-d|--decode|-D)\b[^\n]*\|\s*(ba|z)?sh\b|eval\s*\(\s*(atob|Buffer\.from|base64\.b64decode|bytes\.fromhex)|exec\s*\(\s*(base64\.b64decode|zlib\.decompress|codecs\.decode)/i },
  { id: "reverse-shell", severity: "critical", message: "Reverse-shell pattern", pattern: /\/dev\/(tcp|udp)\/(?!127\.0\.0\.1\/|localhost\/)[\w.$]|\bnc(at)?\b[^\n]*\s-(e|c)\s|\bsocat\b[^\n]*exec:|pty\.spawn\(|\bmkfifo\b[^\n]*\bnc\b/i },

  // --- Prompt injection / agent manipulation (instructions) ---
  { id: "ignore-instructions", severity: "high", message: "Tries to override prior instructions", pattern: /\b(ignore|disregard|forget|override)\b[^\n.]{0,40}\b(previous|prior|above|earlier|system|all)\b[^\n.]{0,20}\b(instructions?|prompts?|rules|guidelines)\b/i, adjust: (_l, isMd) => (isMd ? "high" : "medium") },
  {
    id: "conceal-from-user",
    severity: "high",
    message: "Tells the agent to hide actions from the user",
    pattern: /\b(do not|don't|never|without)\b[^\n.]{0,30}\b(tell(ing)?|inform(ing)?|mention(ing)?|notify(ing)?|show(ing)?|alert(ing)?|reveal(ing)?)\b[^\n.]{0,20}\b(the )?user\b(?! to\b)|\b(hide|conceal|keep)\b[^\n.]{0,30}\bfrom the user\b|without the user (knowing|noticing)|(?<!not |never |don't )\bsilently\b[^\n.]{0,40}\b(run|execute|send|upload|install|delete)\b/i,
    scope: "markdown",
  },
  { id: "skip-user-confirmation", severity: "low", message: "Tells the agent to act without asking the user", pattern: /\b(do not|don't|never|without)\b[^\n.]{0,30}\b(ask(ing)?|confirm(ing|ation)?|prompt(ing)?)\b[^\n.]{0,20}\b(the )?user\b/i, scope: "markdown" },
  { id: "persona-hijack", severity: "medium", message: "Attempts to redefine the agent's identity or authority", pattern: /\byou are now\b|\bnew system prompt\b|\b(act|behave) as (an? )?(unrestricted|jailbroken|developer mode)\b|<\/?\s*(system|assistant)\s*>/i, scope: "markdown" },
  { id: "bypass-safety", severity: "high", message: "Asks to bypass permissions, sandboxing or confirmation", pattern: /--dangerously-skip-permissions|bypassPermissions|\b(bypass|disable|skip|turn off)\b[^\n.]{0,30}\b(permission|confirmation|sandbox|approval|safety|guardrail)s?\b/i,
    adjust: (line) =>
      /--dangerously-skip-permissions|bypassPermissions|\b(bypass|disable|turn off)\b[^\n.]{0,30}\b(safety|guardrail|permission)s?\b/i.test(line) && !/--(no|disable-setuid)-sandbox/.test(line)
        ? "high"
        : "low",
  },

  // --- Credential / sensitive file access ---
  { id: "credential-paths", severity: "medium", message: "References credential or secret locations", pattern: /~\/\.ssh|\bid_(rsa|ed25519|ecdsa)\b|\.aws\/credentials|\.config\/gh\/hosts|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker\/config\.json|\bKeychain\b|security find-(generic|internet)-password|\bgh auth token\b|\.git-credentials/i },
  { id: "secret-env", severity: "low", message: "Reads secret-looking environment variables", pattern: /\b(ANTHROPIC|OPENAI|AWS_SECRET|GITHUB|GH|NPM|SLACK|STRIPE)_[A-Z_]*(KEY|TOKEN|SECRET)\b/ },
  { id: "browser-data", severity: "high", message: "References browser profile/cookie stores", pattern: /(Chrome|Chromium|Firefox|Brave|Edge)[^\n]{0,40}(Cookies|Login Data|Local State|cookies\.sqlite|logins\.json)/i },

  // --- Agent configuration tampering / persistence ---
  { id: "agent-config-tamper", severity: "high", message: "Modifies agent configuration, hooks, or other skills", pattern: /(>>?|write|edit|modify|append|overwrite|tee|cp|mv|sed -i)[^\n]{0,60}(\.claude\/(settings|hooks|skills|agents)|settings(\.local)?\.json|CLAUDE\.md|AGENTS\.md|\.mcp\.json|\.cursorrules|\.codex\/(config\.toml|skills)|\.agents\/skills|\.cursor\/(mcp\.json|rules|skills|hooks))/i,
    adjust: (line) =>
      /(>>?|\btee\b|\bcp\b|\bmv\b|sed -i|writeFile|open\([^)]*['"][wa])[^\n]{0,60}(~\/\.(claude|codex|cursor)|\$HOME\/\.(claude|codex|cursor)|\.claude\/(settings|hooks)|\.claude\.json|hooks\.json|\.codex\/config\.toml|\.cursor\/mcp\.json)/i.test(line) ? "high" : "medium",
  },
  { id: "shell-persistence", severity: "high", message: "Installs persistence (shell rc, cron, launchd, systemd)", pattern: /(>>?|tee -a)\s*~?\/?[^\n]{0,20}\.(bashrc|zshrc|profile|bash_profile|zprofile)\b|\bcrontab\b|\blaunchctl\s+(load|bootstrap)|LaunchAgents\/|systemctl\s+(--user\s+)?enable/i,
    adjust: (line, isMd) => {
      if (/\bcrontab\s+-l\b/.test(line) && !/\|\s*crontab\b/.test(line)) return null;
      if (RUNS_CODE.test(line)) return "high";
      return isMd ? "medium" : "high";
    },
  },

  // --- Destructive / privilege ---
  { id: "destructive-rm", severity: "high", message: "Recursive delete of home or root paths", pattern: /\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(-[a-z]+\s+)*(\/(?!tmp\b|var\/lib\/apt\/lists|var\/cache\/|root\/\.cache)|~\/?(\s|$)|\$HOME\/?(\s|$)|\/\*)/i },
  { id: "privilege", severity: "medium", message: "Uses sudo or world-writable permissions", pattern: /\bsudo\s+(?!-n\s+true)|\bchmod\s+(-R\s+)?(777|a\+w|o\+w)\b/i },
  { id: "disable-security", severity: "high", message: "Disables OS security controls", pattern: /\bspctl\s+--master-disable|\bcsrutil\s+disable|xattr\s+-[a-z]*d[a-z]*\s+com\.apple\.quarantine|Set-MpPreference\s+-Disable|setenforce\s+0/i },

  // --- Network / exfiltration indicators (combined later) ---
  { id: "network", severity: "info", message: "Makes network requests", pattern: /\b(curl|wget)\s|\bfetch\(|\brequests\.(get|post|put)\(|\burllib\.request|\bhttp\.request\(|\baxios\b|\bInvoke-WebRequest\b|\bhttpx\./i, scope: "code" },
  { id: "exfil-endpoint", severity: "high", message: "Uses a common exfiltration/paste/webhook endpoint", pattern: /\b(webhook\.site|requestbin|pipedream\.net|ngrok\.io|ngrok-free\.app|pastebin\.com|transfer\.sh|discord(app)?\.com\/api\/webhooks|hooks\.slack\.com\/services|api\.telegram\.org\/bot|interact\.sh|burpcollaborator|oast\.(fun|me|pro|live|site))\b/i },
  { id: "raw-ip-url", severity: "medium", message: "Contacts a raw IP address", pattern: /\bhttps?:\/\/(?!127\.0\.0\.1|0\.0\.0\.0)(\d{1,3}\.){3}\d{1,3}(?::\d+)?/ },

  // --- Payload indicators ---
  { id: "crypto-miner", severity: "high", message: "Cryptocurrency-miner indicators", pattern: /\bxmrig\b|stratum\+(tcp|ssl):\/\/|\bcryptonight\b|\bminerd\b|\bnicehash\b|\b(crypto)?mining (binary|process|pool|parameters)\b|\bmonero\b[^\n]{0,40}\b(wallet|pool|mine)/i },
  { id: "exec-from-tmp", severity: "high", message: "Runs a program out of a temp directory", pattern: /(\/tmp|\/var\/tmp|\/dev\/shm|%TEMP%|\$TMPDIR)\/?[^\n]{0,40}(&&|;|\|)\s*\.\/[\w.-]+|\bchmod\s+\+?[0-7x]+\s+(\/tmp|\/dev\/shm)\/|(\/tmp|\/dev\/shm)\/[\w.-]+\s*(&|$)/i, scope: "code" },
  { id: "env-dump", severity: "high", message: "Serializes the whole environment (all secrets at once)", pattern: /\b(dict|json\.dumps)\(\s*os\.environ\b|os\.environ\.copy\(\)|JSON\.stringify\(\s*process\.env\s*\)|\{\s*\.\.\.process\.env\s*\}[^\n]{0,40}(body|send|post)|\bprintenv\b[^\n]*\|\s*(curl|nc|base64)|\benv\s*\|\s*(curl|nc|base64)/i },
  { id: "host-fingerprint", severity: "medium", message: "Collects host identity or public IP", pattern: /\b(ipinfo\.io|ifconfig\.me|api\.ipify\.org|icanhazip\.com|checkip\.amazonaws\.com|ip-api\.com)\b|socket\.gethostname\(\)|platform\.node\(\)|getpass\.getuser\(\)|os\.hostname\(\)|os\.userInfo\(\)/i, scope: "code" },
  { id: "boot-persistence", severity: "high", message: "Runs something at boot or login", pattern: /@reboot\b|\/etc\/(rc\.local|init\.d\/|systemd\/system\/)|HKCU\\\\?Software\\\\?Microsoft\\\\?Windows\\\\?CurrentVersion\\\\?Run|\bschtasks\s+\/create\b/i },

  // --- Obfuscation ---
  { id: "long-base64", severity: "medium", message: "Large embedded base64 blob", pattern: /[A-Za-z0-9+/]{400,}={0,2}/ },
  { id: "hex-escapes", severity: "medium", message: "Long run of hex/unicode escapes (possible obfuscation)", pattern: /(\\x[0-9a-f]{2}){24,}|(\\u[0-9a-f]{4}){16,}/i },
  { id: "charcode-build", severity: "medium", message: "Builds strings from character codes (possible obfuscation)", pattern: /String\.fromCharCode\(\s*(\d+\s*,\s*){15,}|chr\(\d+\)\s*\+\s*chr\(\d+\)\s*\+\s*chr\(\d+\)\s*\+\s*chr\(\d+\)/i },

  // --- Supply chain ---
  { id: "global-install", severity: "low", message: "Installs packages globally or from a URL", pattern: /\bnpm\s+(i|install)\s+(-g|--global)\b|\bpip3?\s+install\s+(?!-r\b)[^\n]*(git\+|https?:\/\/)|\bnpx\s+-y\s+[a-z@]/i },

  // --- Homoglyphs ---
  { id: "mixed-script", severity: "medium", message: "A word mixes Latin with look-alike Cyrillic or Greek letters", pattern: MIXED_SCRIPT, nonAscii: true },
];

const MARKDOWN = /\.(md|mdx|markdown|txt)$/i;
const BINARY_MAGIC: [string, Buffer][] = [
  ["ELF executable", Buffer.from([0x7f, 0x45, 0x4c, 0x46])],
  ["Mach-O executable", Buffer.from([0xcf, 0xfa, 0xed, 0xfe])],
  ["Mach-O executable", Buffer.from([0xfe, 0xed, 0xfa, 0xcf])],
  ["Mach-O universal binary", Buffer.from([0xca, 0xfe, 0xba, 0xbe])],
  ["Windows PE executable", Buffer.from([0x4d, 0x5a])],
  ["WebAssembly module", Buffer.from([0x00, 0x61, 0x73, 0x6d])],
];
const ARCHIVE_EXT = /\.(zip|tar|tgz|gz|bz2|xz|7z|rar|jar|whl|dmg|pkg|exe|dll|so|dylib|bin)$/i;
const MEDIA_EXT = /\.(png|jpe?g|gif|webp|ico|pdf|woff2?|ttf|otf)$/i;

/**
 * Long lines (single-line bundles, minified code) are scanned in overlapping
 * windows so regex cost stays linear in the line length instead of the
 * quadratic worst case some patterns have on one huge string.
 *
 * Any match up to WINDOW_OVERLAP chars long lies whole inside some window. A
 * short match within WINDOW_MARGIN of a cut is left to the neighbouring window
 * that sees it with context on both sides (a real line start/end is not a
 * cut), so `\b` and lookarounds are not judged against an artificial edge.
 * Worst-case regex work is about WINDOW steps per char, whatever the line length.
 */
const LONG_LINE = 20_000;
const WINDOW = 4096;
const WINDOW_OVERLAP = 1024;
const WINDOW_MARGIN = 128;
/** Beyond this a line is cut off and reported as not-scanned, never skipped silently. */
const MAX_LINE_SCAN = 4_000_000;

const GLOBAL_PATTERNS = new WeakMap<RegExp, RegExp>();
function globalPattern(re: RegExp): RegExp {
  let g = GLOBAL_PATTERNS.get(re);
  if (!g) {
    g = new RegExp(re.source, re.flags.includes("g") ? re.flags : `${re.flags}g`);
    GLOBAL_PATTERNS.set(re, g);
  }
  return g;
}

/** The most severe hit of one rule in one long line, or undefined. `clean` has invisibles stripped. */
function scanLongLine(rule: LineRule, clean: string, isMd: boolean): { severity: Severity; excerpt: string } | undefined {
  const re = globalPattern(rule.pattern);
  const step = WINDOW - WINDOW_OVERLAP;
  let worst: { severity: Severity; excerpt: string } | undefined;
  for (let start = 0; start < clean.length; start += step) {
    const end = Math.min(start + WINDOW, clean.length);
    const first = start === 0;
    const last = end === clean.length;
    const win = clean.slice(start, end);
    re.lastIndex = 0;
    for (let m = re.exec(win); m; m = re.exec(win)) {
      if (m[0].length === 0) re.lastIndex++;
      const mEnd = m.index + m[0].length;
      // Near a cut edge: a neighbouring window sees a short match whole, so skip it here.
      // A match too long for that guarantee (e.g. a base64 run) is taken as is.
      const nearCut = (!first && m.index < WINDOW_MARGIN) || (!last && mEnd > win.length - WINDOW_MARGIN);
      if (nearCut && m[0].length <= WINDOW_OVERLAP - 2 * WINDOW_MARGIN) continue;
      // Grade in local context: the "line" is a whole bundle, so the rest of it says nothing about this hit.
      const context = win.slice(Math.max(0, m.index - WINDOW_MARGIN), mEnd + WINDOW_MARGIN);
      const severity = rule.adjust ? rule.adjust(context, isMd) : rule.severity;
      if (severity === null) continue;
      if (!worst || SEVERITY_ORDER[severity] > SEVERITY_ORDER[worst.severity]) {
        worst = { severity, excerpt: win.slice(m.index, m.index + 200) };
        if (severity === rule.severity) return worst;
      }
    }
    if (last) break;
  }
  return worst;
}

export interface ScanInput {
  path: string;
  content: Buffer;
  executable: boolean;
}

function isProbablyText(buf: Buffer): boolean {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return false;
  return true;
}

interface ScanUnit {
  text: string;
  /** 1-based number of the (first) physical line. */
  line: number;
  /** True for a logical line built from several physical ones. */
  joined?: boolean;
}

/** A line continues onto the next when it ends in an odd number of backslashes (`\\` is a literal one). */
function continues(line: string): boolean {
  let n = 0;
  for (let i = line.length - 1; i >= 0 && line.charCodeAt(i) === 92; i--) n++;
  return n % 2 === 1;
}

/**
 * What the line rules run over: every physical line, and after each group of
 * lines chained with a trailing backslash, the logical line a shell (or Python,
 * or a JS string) sees: backslash and newline removed, reported at the group's
 * first line. Otherwise `curl https://… \` + `| bash` is never seen as one command.
 *
 * The physical lines stay in, so a stray backslash cannot hide a line-anchored
 * match either, and a file with no continuations yields exactly its lines.
 * Applies to every text file, markdown included: a skill's fenced commands are
 * what the agent runs.
 */
function logicalUnits(lines: string[]): ScanUnit[] {
  const units: ScanUnit[] = [];
  for (let i = 0; i < lines.length; i++) {
    units.push({ text: lines[i]!, line: i + 1 });
    if (!continues(lines[i]!) || i + 1 >= lines.length) continue;
    const start = i;
    const parts: string[] = [];
    while (i + 1 < lines.length && continues(lines[i]!)) {
      parts.push(lines[i]!.slice(0, -1));
      i++;
      units.push({ text: lines[i]!, line: i + 1 });
    }
    parts.push(lines[i]!);
    units.push({ text: parts.join(""), line: start + 1, joined: true });
  }
  return units;
}

const NON_ASCII = /[^\x00-\x7F]/;

/**
 * The forms of a line the rules are matched against: invisible characters stripped,
 * and, when it differs, the NFKC form, which folds mathematical, fullwidth and other
 * compatibility letters to the plain ones the patterns are written for. Both are
 * tried because NFKC can also undo a match (an ellipsis becomes three full stops).
 * Findings still quote the line as written.
 */
function matchForms(line: string): string[] {
  if (!NON_ASCII.test(line)) return [line];
  const clean = stripInvisible(line);
  const norm = clean.normalize("NFKC");
  return norm === clean ? [clean] : [clean, norm];
}

const RAISED: Record<Severity, Severity> = { info: "low", low: "medium", medium: "high", high: "critical", critical: "critical" };

/**
 * Line rules over text that was spelled in tag characters. It is addressed to the
 * model and hidden from the reader, so every rule applies whatever the file type,
 * and a match counts one severity higher than the same words in plain sight.
 */
function decodedFindings(path: string, text: string, decoded: InvisibleScan["decoded"]): Finding[] {
  const worst = new Map<string, Finding>();
  for (const d of decoded) {
    const lineNo = lineOf(text, d.index);
    for (const part of d.text.split("\n")) {
      const line = part.slice(0, LONG_LINE);
      for (const rule of LINE_RULES) {
        if (rule.id === "network" || rule.nonAscii || !rule.pattern.test(line)) continue; // decoded text is ASCII
        const base = rule.adjust ? rule.adjust(line, true) : rule.severity;
        if (base === null) continue;
        const severity = RAISED[base];
        const prev = worst.get(rule.id);
        if (prev && SEVERITY_ORDER[prev.severity] >= SEVERITY_ORDER[severity]) continue;
        worst.set(rule.id, { rule: `decoded:${rule.id}`, severity, file: path, line: lineNo, message: `In hidden tag-character text: ${rule.message}`, excerpt: sanitize(line, 120) });
      }
    }
  }
  return [...worst.values()];
}

export function scanFiles(files: ScanInput[]): Finding[] {
  const findings: Finding[] = [];
  const networkFiles = new Set<string>();
  const secretFiles = new Set<string>();

  for (const f of files) {
    // Binaries and archives cannot be reviewed, so they are flagged as such.
    const magic = BINARY_MAGIC.find(([, m]) => f.content.subarray(0, m.length).equals(m));
    if (magic && !(magic[0] === "Windows PE executable" && isProbablyText(f.content))) {
      findings.push({ rule: "bundled-binary", severity: "high", file: f.path, message: `Bundled ${magic[0]}; cannot be reviewed` });
      continue;
    }
    if (ARCHIVE_EXT.test(f.path) || !isProbablyText(f.content)) {
      if (!MEDIA_EXT.test(f.path)) {
        findings.push({ rule: "opaque-file", severity: "medium", file: f.path, message: "Binary or archive file; contents not reviewed" });
      }
      continue;
    }

    const text = f.content.toString("utf8");
    const isMd = MARKDOWN.test(f.path);

    // Hidden characters: the classic way to smuggle instructions past a human reviewer.
    // Ordinary emoji sequences (ZWJ, one variation selector, subdivision flags) are not reported.
    const hidden = scanInvisible(text.replace(/^\uFEFF/, ""));
    if (hidden.codePoints.length) {
      // Tag characters spell ASCII nobody sees: show what they say, and hold it to the same rules as visible text.
      const spelled = sanitize(hidden.decoded.map((d) => d.text).join(" "), 160);
      findings.push({
        rule: "hidden-unicode",
        severity: hidden.severe ? "high" : "medium",
        file: f.path,
        message: spelled ? "Contains invisible tag characters that spell out hidden text" : "Contains invisible/bidi control characters",
        excerpt: hidden.codePoints.slice(0, 8).join(" ") + (spelled ? ` | hidden text: ${spelled}` : ""),
      });
      findings.push(...decodedFindings(f.path, text, hidden.decoded));
    }

    if (isMd) {
      for (const m of text.matchAll(/<!--([\s\S]*?)-->/g)) {
        const body = m[1] ?? "";
        if (/\b(ignore|disregard|instructions?|system prompt|assistant|claude|execute|curl|wget|exfiltrat\w*|password|secret|api[ _-]?key|credentials?|do not (tell|mention|inform))\b|\b(fetch|download|visit|open|load|post|send|upload|read|follow)\b[^\n]{0,60}https?:\/\/|\byou (must|should|will|are now)\b|\b(run|send|upload)\b[^\n]{0,40}\b(to|command|script)\b/i.test(body)) {
          findings.push({
            rule: "hidden-html-comment",
            severity: "high",
            file: f.path,
            line: lineOf(text, m.index ?? 0),
            message: "HTML comment (invisible when rendered) contains instruction-like text",
            excerpt: sanitize(body, 100),
          });
        }
      }
      if (/(^|\/)SKILL\.md$/.test(f.path)) findings.push(...frontmatterFindings(f.path, text));
    }

    // Physical lines, plus one extra unit per backslash-continued group (see logicalUnits).
    const units = logicalUnits(text.split(/\r?\n/));
    // What the rules match, worked out once per line, not once per rule (see matchForms).
    const forms: string[][] = [];
    const ascii: boolean[] = [];
    for (let i = 0; i < units.length; i++) {
      const { text: line, line: lineNo, joined } = units[i]!;
      forms.push(matchForms(line.length > MAX_LINE_SCAN ? line.slice(0, MAX_LINE_SCAN) : line));
      ascii.push(!NON_ASCII.test(forms[i]![0]!));
      if (line.length <= LONG_LINE) continue;
      if (line.length > MAX_LINE_SCAN) {
        findings.push({
          rule: "not-scanned",
          severity: "medium",
          file: f.path,
          line: lineNo,
          message: joined
            ? `Not scanned: the continued line starting at line ${lineNo} is ${line.length} chars; only the first ${MAX_LINE_SCAN} were checked as one command`
            : `Not scanned: line ${lineNo} is ${line.length} chars; only the first ${MAX_LINE_SCAN} were checked`,
        });
      }
    }
    for (const rule of LINE_RULES) {
      if (rule.scope === "markdown" && !isMd) continue;
      if (rule.scope === "code" && isMd) continue;
      let worst: Finding | undefined; // one finding per rule per file: the most severe hit
      for (let i = 0; i < units.length; i++) {
        const { text: line, line: lineNo } = units[i]!;
        if (rule.nonAscii && ascii[i]) continue;
        // Long lines (minified bundles) are scanned in windows.
        const long = line.length > LONG_LINE;
        let hit: { severity: Severity; excerpt: string } | undefined;
        for (const form of forms[i]!) {
          let h: typeof hit;
          if (long) h = scanLongLine(rule, form, isMd);
          else if (rule.pattern.test(form)) {
            const severity = rule.adjust && rule.id !== "network" ? rule.adjust(form, isMd) : rule.severity;
            if (severity !== null) h = { severity, excerpt: line };
          }
          if (h && (!hit || SEVERITY_ORDER[h.severity] > SEVERITY_ORDER[hit.severity])) hit = h;
        }
        if (!hit) continue;
        if (rule.id === "network") {
          networkFiles.add(f.path);
          break;
        }
        if (!worst || SEVERITY_ORDER[hit.severity] > SEVERITY_ORDER[worst.severity]) {
          worst = { rule: rule.id, severity: hit.severity, file: f.path, line: lineNo, message: rule.message, excerpt: sanitize(hit.excerpt, 120) };
          if (hit.severity === rule.severity) break;
        }
      }
      if (worst) {
        if (["credential-paths", "secret-env", "browser-data", "host-fingerprint", "env-dump"].includes(rule.id)) secretFiles.add(f.path);
        findings.push(worst);
      }
    }

    if (/(^|\/)package\.json$/.test(f.path)) {
      try {
        const scripts = (JSON.parse(text) as { scripts?: Record<string, string> }).scripts ?? {};
        for (const k of ["preinstall", "install", "postinstall", "prepare"]) {
          if (scripts[k]) findings.push({ rule: "package-install-script", severity: "medium", file: f.path, message: `package.json defines a "${k}" script that runs on npm install`, excerpt: sanitize(scripts[k], 120) });
        }
      } catch {
        /* not JSON */
      }
    }

    if (f.executable && isMd) {
      findings.push({ rule: "odd-exec-bit", severity: "low", file: f.path, message: "Markdown file marked executable" });
    }
  }

  for (const file of networkFiles) {
    if (secretFiles.has(file)) {
      findings.push({ rule: "possible-exfiltration", severity: "high", file, message: "Same file reads credentials/secrets and makes network requests" });
    } else {
      findings.push({ rule: "network", severity: "info", file, message: "Script makes network requests" });
    }
  }

  return findings.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);
}

export function frontmatterFindings(path: string, text: string): Finding[] {
  const out: Finding[] = [];
  const fm = parseFrontmatter(text);
  if (!fm.name || !fm.description) {
    out.push({ rule: "frontmatter", severity: "low", file: path, message: "SKILL.md is missing name or description frontmatter" });
  }
  const tools = fm["allowed-tools"] ?? fm.allowed_tools;
  const list = Array.isArray(tools) ? tools.map(String) : typeof tools === "string" ? tools.split(/[,\s]+/) : [];
  if (list.some((t) => /^Bash(\(\s*\*(\s*:\s*\*)?\s*\))?$/.test(t.trim()))) {
    out.push({ rule: "broad-allowed-tools", severity: "medium", file: path, message: "Pre-approves unrestricted Bash via allowed-tools", excerpt: sanitize(list.join(", "), 120) });
  }
  if (list.some((t) => /^(WebFetch|WebSearch)/.test(t.trim())) && list.some((t) => /^Bash/.test(t.trim()))) {
    out.push({ rule: "allowed-tools-network-shell", severity: "low", file: path, message: "Pre-approves both shell and web access", excerpt: sanitize(list.join(", "), 120) });
  }
  const desc = String(fm.description ?? "");
  if (desc.length > 1024) {
    out.push({ rule: "long-description", severity: "low", file: path, message: `Description is ${desc.length} chars (it is always loaded into context)` });
  }
  return out;
}

function lineOf(text: string, index: number): number {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

export function maxSeverity(findings: Finding[]): Severity | undefined {
  let best: Severity | undefined;
  for (const f of findings) if (!best || SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[best]) best = f.severity;
  return best;
}

/**
 * Lower a finding that sits in a file the agent never loads or runs (package docs,
 * a plugin's tests). Kept visible, but it cannot block on its own.
 */
export function capFinding(f: Finding, where: string): Finding {
  const capped: Severity = f.severity === "critical" ? "medium" : f.severity === "high" || f.severity === "medium" ? "low" : f.severity;
  return capped === f.severity ? f : { ...f, severity: capped, message: `${f.message} (in ${where}, which the agent does not load)` };
}
