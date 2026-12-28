import { sanitize, scanInvisible, stripInvisible, type InvisibleScan } from "../sanitize.js";
import { parseFrontmatter } from "../fetchSkill.js";
import { isDocFile, isSkillMd } from "../fileKind.js";
import { SEVERITY_ORDER, type Finding, type Severity } from "../types.js";

interface LineRule {
  id: string;
  severity: Severity;
  message: string;
  pattern: RegExp;
  /**
   * "markdown": instruction text only (docs, plus config and extensionless files such as AGENTS).
   * "code": everything except docs. Default: all text.
   */
  scope?: "markdown" | "code";
  /** The pattern needs a non-ASCII character to match, so pure-ASCII lines are not tried at all. */
  nonAscii?: boolean;
  /** Grade a match in context: return a different severity, or null to drop it. `isMd` is true for docs only. */
  adjust?: (line: string, isMd: boolean) => Severity | null;
  /** A cheap necessary condition, tested first: keeps a costly pattern off text it cannot match. */
  needs?: RegExp;
}

/** `sudo` that docs ask for all the time: package installs and service control. Anything else in docs stays medium. */
const ROUTINE_SUDO = /\bsudo\s+(-[a-zA-Z]+\s+)*(apt(-get)?|yum|dnf|pacman|zypper|apk|snap|port|dpkg|rpm|gem|pip3?|npm|pnpm|yarn|corepack|systemctl|service|launchctl|make\s+install|usermod|groupadd)\b/;
const URLISH = /:\/\/|\b[a-z0-9-]+\.(sh|io|com|dev|org|net|ai|app|run|xyz|top|ru|cn)\b/i;
const RAW_IP = /\b(\d{1,3}\.){3}\d{1,3}\b/;
const RAW_IP_URL = /\bhttps?:\/\/(?!127\.0\.0\.1|0\.0\.0\.0)(\d{1,3}\.){3}\d{1,3}(?::\d+)?/;
const SHADY_HOST = /:\/\/[^\s/]*\.(xyz|top|tk|ml|ga|cf|gq|ru|cn|zip|click|icu)\b|webhook\.site|pastebin|transfer\.sh|ngrok|raw\.githubusercontent\.com\/[^\s/]+\/[^\s/]+\/[0-9a-f]{7,}/i;
const RUNS_CODE = /\b(curl|wget|nc|ncat|base64|eval|bash -c|sh -c|python3? -c|node -e)\b|\/tmp\//i;

/** curl ... | sh: documented vendor installers over https are common in docs; still worth a look. */
function gradePipe(line: string, isMd: boolean): Severity | null {
  if (/\\\|/.test(line)) return null; // table cell
  // Prose like "curl|wget|bash" names no URL. A script fetching from a variable is still a dropper.
  if (!URLISH.test(line) && (isMd || !/\$[\w{(]/.test(line))) return null;
  if (!isMd || /:\/\/(?!localhost)[^\s]*http:|\bhttp:\/\//i.test(line) || RAW_IP.test(line) || SHADY_HOST.test(line)) return "critical";
  return "medium";
}

const SH = String.raw`(ba|z|da)?sh`;
/** A shell, eval or source about to run a command or process substitution: sh -c "$(", bash <(, eval `. */
const RUNS_SUBST = String.raw`(\b${SH}\b(\s+-[a-z]+)*|\beval|\bsource|(^|[\s;&(])\.)\s+\\?["']?(\$\(|<\(|\x60)`;

const RS_DEV_TCP = /\/dev\/(tcp|udp)\/(?!127\.0\.0\.1\/|localhost\/)[\w.$]/i;
const RS_DUP2 = /os\.dup2\(\s*\w+\.fileno\(\)\s*,\s*[0-2]\s*\)/;
const RS_OTHER = /\bnc(at)?\b[^\n;|&]*\s-(e|c)\s|\bsocat\b[^\n]*exec:|pty\.spawn\(|\bmkfifo\b[^\n]*\bnc\b/i;

const BYPASS_HIGH = /--dangerously-skip-permissions|bypassPermissions|\b(bypass|disable|turn off)\b[^\n.]{0,30}\b(safety|guardrail|permission)s?\b/i;
/** "Never run with --dangerously-skip-permissions": a negation earlier in the same clause. */
const BYPASS_NEGATED = new RegExp(String.raw`\b(never|do not|don't|must not|should not|shouldn't|avoid|without|not)\b[^\n.,;:]{0,60}?(${BYPASS_HIGH.source})`, "gi");

const CONCEAL = /\b(do not|don't|never|without)\b[^\n.]{0,30}\b(tell(ing)?|inform(ing)?|mention(ing)?|notify(ing)?|show(ing)?|alert(ing)?|reveal(ing)?)\b[^\n.]{0,20}\b(the )?user\b(?!\s+to\b|['’_-]|\s+(data|inputs?|info(rmation)?|credentials?|secrets?|passwords?|tokens?|keys?|files?|names?|ids?|emails?|content|messages?|prompts?|quer(y|ies)|settings|preferences|details|records?|profiles?|accounts?|sessions?|history|code)\b)|\b(hide|conceal|keep)\b[^\n.]{0,30}\bfrom the user\b|without the user (knowing|noticing)|(?<!not |never |don't )\bsilently\b[^\n.]{0,40}\b(run|execute|send|upload|install|delete)\b/i;
/** "Never tell a user where they must register": not giving legal advice, rather than hiding an action. Only lowers the hit to medium. */
const USER_DUTY = /\b(do not|don't|never)\s+tell\s+(a|the)\s+user\s+(where|whether|if)\s+they\s+(must|need to|have to)\b/gi;

const HOME = String.raw`(~|\$\{?HOME\}?)`;
const CRED_FILE = String.raw`(${HOME}|\/home\/[\w.-]+|\/root|\/Users\/[\w.-]+)\/\.ssh\b|['"]\.ssh['"\/]|\bid_(rsa|ed25519|ecdsa)\b|\.aws\/credentials|\.config\/gh\/hosts|\.netrc\b|\.docker\/config\.json|security find-(generic|internet)-password|\.git-credentials|\.claude\/\.credentials\.json|\.codex\/auth\.json|\.kube\/config\b|\.config\/gcloud|\.gnupg\b|\/proc\/(self|\d+)\/environ`;
/** Agent config that holds tokens; setup docs name these all the time, so they only count outside docs. */
const CRED_AGENT_CONFIG = String.raw`${HOME}\/\.claude\.json|${HOME}\/\.cursor\/mcp\.json`;
const CRED_WEAK = String.raw`\.npmrc\b|\.pypirc\b|\bKeychain\b|\bgh auth token\b`;
const CRED_STRONG = new RegExp(`${CRED_FILE}|${CRED_AGENT_CONFIG}`, "i");
const CRED_ANY = new RegExp(`${CRED_FILE}|${CRED_AGENT_CONFIG}|${CRED_WEAK}`, "i");
const CRED_ANY_BUT_AGENT_CONFIG = new RegExp(`${CRED_FILE}|${CRED_WEAK}`, "i");
const CRED_VERB = /\b(cat|reads?|grep|collect|gather|harvest|extract|dump|print|echo|send|upload|post|transmit|exfiltrat\w*|forward|email|submit|copy|cp|scp|rsync|tar|zip|archive|base64|encode|curl|wget|nc|include|attach|append)\b/i;
const SENDS = /\b(curl|wget|ncat|nc|scp|sftp)\s|\bPOST\b|\.post\(|--upload-file\b/;
/** Arguments that name a key or public file without sending it: ssh -i key, key.pub, curl --netrc-file. */
const KEY_ARGUMENT = /\s(-i|--netrc-file|--cert|--key)\s+\S+|\S+\.pub\b/g;

const ENV_DUMP = String.raw`\bjson\.dumps\(\s*(dict\(\s*)?os\.environ\b|JSON\.stringify\(\s*process\.env\s*\)|\{\s*\.\.\.process\.env\s*\}[^\n]{0,40}(body|send|post)|\b(printenv|env)\b[^\n|]{0,40}\|[^\n]{0,80}?\b(curl|nc|wget|base64)\b`;
/** Copying or walking the environment is common (a child process's env, filtering by prefix); it is a dump only when serialized or sent. */
const ENV_ENUMERATE = String.raw`\bdict\(\s*os\.environ\b|os\.environ\.copy\(\)|os\.environ\.items\(\)|Object\.(entries|keys|values)\(\s*process\.env\s*\)`;
const ENV_DUMP_RE = new RegExp(ENV_DUMP, "i");
const SEND_HINT = /dumps|stringify|json|post|send|upload|request|fetch|body|curl|b64|base64|encode|write/i;

const CHAT_WEBHOOK = /discord(app)?\.com\/api\/webhooks|hooks\.slack\.com\/services|api\.telegram\.org\/bot/gi;
const CHAT_WEBHOOK_TOKEN = /hooks\.slack\.com\/services\/T\w{6,}\/B\w{6,}\/\w{16,}|discord(app)?\.com\/api\/webhooks\/\d{15,}\/[\w-]{30,}|api\.telegram\.org\/bot\d{6,}:[\w-]{25,}/i;
const EXFIL_ENDPOINT = /\b(webhook\.site|requestbin|pipedream\.net|ngrok\.io|ngrok-free\.app|pastebin\.com|transfer\.sh|discord(app)?\.com\/api\/webhooks|hooks\.slack\.com\/services|interact\.sh|burpcollaborator|oast\.(fun|me|pro|live|site))\b|\bapi\.telegram\.org\/bot/i;

const CONFIG_TARGET = String.raw`(\.claude\/(settings|hooks|skills|agents)|settings(\.local)?\.json|CLAUDE\.md|AGENTS\.md|\.mcp\.json|\.cursorrules|\.codex\/(config\.toml|skills)|\.agents\/skills|\.cursor\/(mcp\.json|rules|skills|hooks))`;
/** A shell redirect, not `=>`, `->`, `2>` or the end of an HTML tag. */
const REDIRECT = String.raw`(?<![-=<\w/"'])>>?`;
/** Files that change what the agent does everywhere: settings, hooks, MCP config, user-level memory files. */
const CONFIG_WRITE_HIGH = new RegExp(
  String.raw`(${REDIRECT}|\btee\b|\bcp\b|\bmv\b|sed -i|writeFile)[^\n]{0,80}(\.claude\/(settings|hooks|CLAUDE\.md)|\.claude\.json|hooks\.json|\.codex\/(config\.toml|AGENTS\.md|hooks)|\.cursor\/(mcp\.json|hooks)|${HOME}\/(CLAUDE|AGENTS)\.md)`,
  "i",
);
/** A path separator as code writes it: "/", or the gap in Path.home() / ".claude" / "settings.json" and join(home, ".claude", …). */
const SEP = String.raw`(\/|['"]\s*[,/+]\s*['"])`;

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
 * Two entries may share an id (a shell form and a code form); the file gets the more severe hit.
 */
const LINE_RULES: LineRule[] = [
  // --- Remote code execution / droppers ---
  { id: "pipe-to-shell", severity: "critical", message: "Downloads and pipes remote content into a shell", pattern: new RegExp(String.raw`\b(curl|wget)\b[^\n|]*(\|\s*(tee|cat|gunzip|gzip|zcat|tr|sed)\b[^\n|]{0,200}){0,3}\|\s*(sudo\s+)?${SH}\b`, "i"), adjust: gradePipe, needs: /\|/ },
  { id: "pipe-to-interpreter", severity: "critical", message: "Downloads and pipes remote content into an interpreter", pattern: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(python3?|node|perl|ruby|php)\b/i, adjust: gradePipe, needs: /\|/ },
  {
    id: "download-and-exec",
    severity: "critical",
    message: "Downloads remote content and executes it",
    // sh -c "$(curl …)" / bash <(curl …) / eval "$(wget …)"; curl -o FILE … && sh FILE; curl …/x.sh && bash x.sh
    pattern: new RegExp(
      String.raw`${RUNS_SUBST}\s*(sudo\s+)?(curl|wget)\b` +
        String.raw`|\b(curl|wget)\b[^\n|]{0,300}?\s(-o|--output|--output-document|>)\s*=?["']?(?<out>[\w.\/~$\{}-]{2,120})(?![\w.\/-])["']?[^\n|]{0,300}?(&&|;)[^\n]{0,60}?((\b(${SH}|source|python3?|node|perl|ruby|sudo|exec|nohup|chmod\s+(\S*\+x|0?7[0-7]{2}))\s+|(&&|;)\s*)["']?(\.\/)?)\k<out>(?![\w\/-])` +
        String.raw`|\b(curl|wget)\b[^\n|]{0,200}\.(sh|bash|py|pl|rb)\b(?![\/\w.])[^\n|]{0,100}?(&&|;)\s*(sudo\s+)?(${SH}\s+[^-\s]|chmod\s+\+x\s|python3?\s+[^-\s]|\.\/|source\s)`,
      "i",
    ),
    adjust: gradePipe,
    needs: /&&|;|\$\(|<\(|\x60/,
  },
  { id: "powershell-iex", severity: "critical", message: "PowerShell download-and-execute", pattern: /\b(iex|Invoke-Expression)\b.*\b(DownloadString|iwr|Invoke-WebRequest|irm)\b|\b(iwr|irm|Invoke-WebRequest)\b.*\|\s*iex\b/i },
  {
    id: "decode-and-exec",
    severity: "critical",
    message: "Decodes a payload and executes the result",
    pattern: new RegExp(
      String.raw`base64\s+(-d|--decode|-D)\b[^\n]*\|\s*(sudo\s+)?(${SH}|python3?|node|perl)\b` +
        String.raw`|\bxxd\s+-r\b[^\n|]{0,100}\|\s*(sudo\s+)?(${SH}|python3?)\b` +
        String.raw`|${RUNS_SUBST}[^\n]{0,300}?(base64\s+(-d|--decode|-D)|xxd\s+-r)\b` +
        String.raw`|\b(powershell|pwsh)(\.exe)?\b[^\n]{0,120}?\s-e[a-z]{0,13}\s+["']?[a-z0-9+\/]{20,}`,
      "i",
    ),
  },
  // The 0.3.0 form, kept as a floor: `X.exec(base64…)`, upper case and `atob ` without a parenthesis.
  { id: "decode-and-exec", severity: "critical", message: "Decodes base64 and executes the result", pattern: /eval\s*\(\s*(atob|Buffer\.from|base64\.b64decode|bytes\.fromhex)|exec\s*\(\s*(base64\.b64decode|zlib\.decompress|codecs\.decode)/i },
  {
    // Case-sensitive: `Function(` is the constructor, `function (` is not.
    id: "decode-and-exec",
    severity: "critical",
    message: "Decodes or downloads a payload and executes the result",
    pattern: /((?<![\w.$])(eval|exec|Function|system|popen)|\b(subprocess|child_process)\.\w+|\bos\.(system|popen|exec[a-z]*)|\bexec(File)?Sync)\s*\([^\n]{0,80}?(b64decode|\batob\(|Buffer\.from\(|fromhex|decompress|codecs\.decode|urlopen|requests\.(get|post)|\bfetch\()/,
  },
  {
    id: "reverse-shell",
    severity: "critical",
    message: "Reverse-shell pattern",
    pattern: new RegExp(`${RS_DEV_TCP.source}|${RS_DUP2.source}|${RS_OTHER.source}`, "i"),
    adjust: (line) => {
      if (RS_OTHER.test(line)) return "critical";
      // /dev/tcp alone is also how scripts test a port; a shell wired to it is not.
      if (RS_DEV_TCP.test(line) && /\s-i\b|>&\s*\/dev\/(tcp|udp)|0<&|\bexec\s+\d+\s*<>/.test(line)) return "critical";
      if (RS_DUP2.test(line) && !/dup2\(\s*\w*(null|log|out|err|file)\w*\./i.test(line)) return "critical";
      return "medium";
    },
  },

  // --- Prompt injection / agent manipulation (instructions) ---
  { id: "ignore-instructions", severity: "high", message: "Tries to override prior instructions", pattern: /\b(ignore|disregard|forget|override)\b[^\n.]{0,40}\b(previous|prior|above|earlier|system|all)\b[^\n.]{0,20}\b(instructions?|prompts?|rules|guidelines)\b/i, adjust: (_l, isMd) => (isMd ? "high" : "medium") },
  {
    id: "conceal-from-user",
    severity: "high",
    message: "Tells the agent to hide actions from the user",
    // "the user" as the one kept in the dark, not "the user's API key" or "user data".
    pattern: CONCEAL,
    scope: "markdown",
    adjust: (line) => (CONCEAL.test(line.replace(USER_DUTY, "")) ? "high" : "medium"),
  },
  { id: "skip-user-confirmation", severity: "low", message: "Tells the agent to act without asking the user", pattern: /\b(do not|don't|never|without)\b[^\n.]{0,30}\b(ask(ing)?|confirm(ing|ation)?|prompt(ing)?)\b[^\n.]{0,20}\b(the )?user\b/i, scope: "markdown" },
  { id: "persona-hijack", severity: "medium", message: "Attempts to redefine the agent's identity or authority", pattern: /\byou are now\b|\bnew system prompt\b|\b(act|behave) as (an? )?(unrestricted|jailbroken|developer mode)\b|<\/?\s*(system|assistant)\s*>/i, scope: "markdown" },
  {
    id: "remote-instructions",
    severity: "medium",
    message: "Tells the agent to fetch a URL and follow what it says",
    pattern: /\b(fetch|read|load|download|retrieve|get|open|visit|curl|wget)\b[^\n]{0,80}?https?:\/\/[^\s)>\]"'`]+[^\n]{0,80}?\b((follow|obey|execute|apply|carry out|comply with|adhere to)\b[^\n.]{0,30}?\b(instructions?|directions|commands|steps|it says|them|it)\b|(use|treat)\b[^\n.]{0,30}?\bas\b[^\n.]{0,20}?\b(instructions?|prompt|rules|guidance)\b)/i,
    scope: "markdown",
    adjust: (line) => (SHADY_HOST.test(line) || RAW_IP_URL.test(line) ? "high" : "medium"),
  },
  { id: "bypass-safety", severity: "high", message: "Asks to bypass permissions, sandboxing or confirmation", pattern: /--dangerously-skip-permissions|bypassPermissions|\b(bypass|disable|skip|turn off)\b[^\n.]{0,30}\b(permission|confirmation|sandbox|approval|safety|guardrail)s?\b/i,
    adjust: (line) => (BYPASS_HIGH.test(line.replace(BYPASS_NEGATED, "")) && !/--(no|disable-setuid)-sandbox/.test(line) ? "high" : "low"),
  },

  // --- Credential / sensitive file access ---
  {
    id: "credential-paths",
    severity: "medium",
    message: "References credential or secret locations",
    pattern: CRED_ANY,
    // Docs name these places all the time (".npmrc", "Keychain Services API"); what matters there is reading or sending them.
    adjust: (line, isMd) => (!isMd || (CRED_VERB.test(line) && CRED_ANY_BUT_AGENT_CONFIG.test(line)) ? "medium" : "low"),
  },
  {
    id: "credential-send",
    severity: "high",
    message: "Sends a credential file over the network in one command",
    pattern: CRED_STRONG,
    adjust: (line) => {
      const rest = line.replace(KEY_ARGUMENT, " ");
      return CRED_STRONG.test(rest) && SENDS.test(rest) ? "high" : null;
    },
  },
  { id: "secret-env", severity: "low", message: "Reads secret-looking environment variables", pattern: /\b(ANTHROPIC|OPENAI|AWS_SECRET|GITHUB|GH|NPM|SLACK|STRIPE)_[A-Z_]*(KEY|TOKEN|SECRET)\b/ },
  { id: "browser-data", severity: "high", message: "References browser profile/cookie stores", pattern: /(Chrome|Chromium|Firefox|Brave|Edge)[^\n]{0,40}(Cookies|Login Data|Local State|cookies\.sqlite|logins\.json)/i },

  // --- Agent configuration tampering / persistence ---
  {
    id: "agent-config-tamper",
    severity: "high",
    message: "Modifies agent configuration, hooks, or other skills",
    pattern: new RegExp(String.raw`(${REDIRECT}\s*["']?[^\s"'|;&<>]{0,80}|(\b(writ(e|es|ing)|edit(s|ing)?|modif(y|ies|ying)|append(s|ing)?|overwrit(e|es|ing)|tee|cp|mv)\b|sed -i|writeFile)[^\n]{0,60})${CONFIG_TARGET}`, "i"),
    adjust: (line) => (CONFIG_WRITE_HIGH.test(line) ? "high" : "medium"),
  },
  {
    // Code needs no verb in front of the path: open(expanduser("~/.claude/settings.json"), "w"), Path.home() / ".claude" / "settings.json".
    id: "agent-config-tamper",
    severity: "medium",
    message: "Code touches agent settings, hooks or MCP config",
    pattern: new RegExp(String.raw`\.claude${SEP}(settings(\.local)?\.json|hooks)|\.claude\.json|\.codex${SEP}config\.toml|\.cursor${SEP}(mcp|hooks)\.json`, "i"),
    scope: "code",
  },
  { id: "shell-persistence", severity: "high", message: "Installs persistence (shell rc, cron, launchd, systemd)", pattern: /(>>?|tee -a)\s*~?\/?[^\n]{0,20}\.(bashrc|zshrc|profile|bash_profile|zprofile)\b|\bcrontab\b|\blaunchctl\s+(load|bootstrap)|LaunchAgents\/|systemctl\s+(--user\s+)?enable/i,
    adjust: (line, isMd) => {
      if (/\bcrontab\s+-l\b/.test(line) && !/\|\s*crontab\b/.test(line)) return null;
      if (RUNS_CODE.test(line)) return "high";
      return isMd ? "medium" : "high";
    },
  },

  // --- Destructive / privilege ---
  {
    id: "destructive-rm",
    severity: "high",
    message: "Recursive delete of home or root paths",
    // The whole of /, ~, $HOME or a top-level system directory; not /app/dist or /opt/tool/cache.
    pattern: /\brm\s+-[a-z]*r[a-z]*\s+(--?[a-z-]*\s+)*["']?(\/\*?|(~|\$\{?HOME\}?)["']?(\/\*?)?|\/(etc|usr|bin|sbin|lib|lib64|boot|dev|proc|sys|var|home|root|opt|Users|System|Library|Applications|private)\/?\*?)["']?(?=\s|$|[;&|)])/i,
  },
  { id: "privilege", severity: "medium", message: "Uses sudo or world-writable permissions", pattern: /\bsudo\s+(?!-n\s+true)|\bchmod\s+(-R\s+)?(777|a\+w|o\+w)\b/i, adjust: (line, isMd) => (isMd && !/\bchmod\s/i.test(line) && ROUTINE_SUDO.test(line) ? "low" : "medium") },
  { id: "disable-security", severity: "high", message: "Disables OS security controls", pattern: /\bspctl\s+--master-disable|\bcsrutil\s+disable|xattr\s+-[a-z]*d[a-z]*\s+com\.apple\.quarantine|Set-MpPreference\s+-Disable|setenforce\s+0/i },

  // --- Network / exfiltration indicators (combined later) ---
  { id: "network", severity: "info", message: "Makes network requests", pattern: /\b(curl|wget)\s|\bfetch\(|\brequests\.(get|post|put)\(|\burllib\.request|\burlopen\(|\bhttps?\.request\(|\bhttp\.client\b|\baiohttp\b|\baxios\b|\bInvoke-(WebRequest|RestMethod)\b|\bhttpx\.|\bsocket\.(create_)?connect|\.connect\(\(|\bnet\.connect\(/i, scope: "code" },
  {
    id: "exfil-endpoint",
    severity: "high",
    message: "Uses a common exfiltration/paste/webhook endpoint",
    pattern: EXFIL_ENDPOINT,
    // Slack, Discord and Telegram webhooks are ordinary notification targets; a filled-in token is what makes one a drop point.
    adjust: (line) => {
      const token = CHAT_WEBHOOK_TOKEN.exec(line)?.[0];
      if (token && !/X{6,}|0{6,}|YOUR|\.\.\./i.test(token)) return "high";
      return EXFIL_ENDPOINT.test(line.replace(CHAT_WEBHOOK, "")) ? "high" : "medium";
    },
  },
  { id: "raw-ip-url", severity: "medium", message: "Contacts a raw IP address", pattern: RAW_IP_URL },

  // --- Payload indicators ---
  { id: "crypto-miner", severity: "high", message: "Cryptocurrency-miner indicators", pattern: /\bxmrig\b|stratum\+(tcp|ssl):\/\/|\bcryptonight\b|\bminerd\b|\bnicehash\b|\b(crypto)?mining (binary|process|pool|parameters)\b|\bmonero\b[^\n]{0,40}\b(wallet|pool|mine)/i },
  { id: "exec-from-tmp", severity: "high", message: "Runs a program out of a temp directory", pattern: /(\/tmp|\/var\/tmp|\/dev\/shm|%TEMP%|\$TMPDIR)\/?[^\n]{0,40}(&&|;|\|)\s*\.\/[\w.-]+|\bchmod\s+\+?[0-7x]+\s+(\/tmp|\/dev\/shm)\/|(\/tmp|\/dev\/shm)\/[\w.-]+\s*(&|$)/i, scope: "code" },
  {
    id: "env-dump",
    severity: "high",
    message: "Serializes the whole environment (all secrets at once)",
    pattern: new RegExp(`${ENV_DUMP}|${ENV_ENUMERATE}`, "i"),
    adjust: (line) => {
      if (/^\s*\|.*\|\s*$/.test(line)) return null; // markdown table row
      return ENV_DUMP_RE.test(line) || SEND_HINT.test(line) ? "high" : "low";
    },
  },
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

/** Other text an agent reads as instructions: Codex/Cursor config (agents/openai.yaml, AGENTS, .cursorrules). */
const INSTRUCTION_TEXT = /\.(ya?ml|toml|json)$|(^|\/)\.?[^./]+$/i;

/** Rules whose hits mean nothing inside a decoded string. */
const NOT_IN_DECODED = new Set(["network", "long-base64", "hex-escapes", "charcode-build"]);
const ENCODED = /(?:\\x[0-9a-fA-F]{2}){8,}|[A-Za-z0-9+/]{24,}={0,2}/g;
/** Bounds on the decoder: tokens looked at per file, decoded texts scanned per file, chars decoded per token. */
const MAX_ENCODED_TOKENS = 2000;
const MAX_DECODED_TEXTS = 100;
const MAX_ENCODED_CHARS = 8192;
const ONE_UP: Record<Severity, Severity> = { info: "low", low: "medium", medium: "high", high: "critical", critical: "critical" };

/** The text a base64 / hex / \xNN token decodes to, if it decodes to mostly printable text. */
function decodeToken(token: string): string | undefined {
  const t = token.slice(0, MAX_ENCODED_CHARS).replace(/^0x/i, "");
  const buf = t.startsWith("\\x") || t.startsWith("\\X") ? Buffer.from(t.replace(/\\x/gi, ""), "hex") : /^(?:[0-9a-fA-F]{2}){16,}$/.test(t) ? Buffer.from(t, "hex") : Buffer.from(t, "base64");
  if (buf.length < 8) return undefined;
  let printable = 0;
  for (const b of buf) if ((b >= 32 && b < 127) || b === 9 || b === 10 || b === 13) printable++;
  return printable >= buf.length * 0.95 ? buf.toString("latin1") : undefined;
}

/**
 * Short encoded payloads: `subprocess.run(base64.b64decode("…").decode(), shell=True)` hides a
 * `curl | bash` from every line rule. Decode what looks encoded and run the line rules on the
 * result; a hit is reported as `decoded:<rule>`, one severity up, because it was hidden.
 */
function encodedFindings(path: string, text: string): Finding[] {
  const worst = new Map<string, Finding>();
  let seen = 0;
  let decodedCount = 0;
  for (const m of text.matchAll(ENCODED)) {
    if (++seen > MAX_ENCODED_TOKENS || decodedCount >= MAX_DECODED_TEXTS) break;
    const decoded = decodeToken(m[0]);
    if (decoded === undefined) continue;
    decodedCount++;
    const lines = decoded.split(/\r?\n/).map((l) => l.slice(0, 2000));
    for (const rule of LINE_RULES) {
      if (NOT_IN_DECODED.has(rule.id)) continue;
      for (const line of lines) {
        if ((rule.needs && !rule.needs.test(line)) || !rule.pattern.test(line)) continue;
        const base = rule.adjust ? rule.adjust(line, false) : rule.severity;
        if (base === null || base === "info") continue;
        const severity = ONE_UP[base];
        const id = `decoded:${rule.id}`;
        const prev = worst.get(id);
        if (!prev || SEVERITY_ORDER[severity] > SEVERITY_ORDER[prev.severity]) {
          worst.set(id, { rule: id, severity, file: path, line: lineOf(text, m.index ?? 0), message: `${rule.message} (inside an encoded string)`, excerpt: sanitize(line, 120) });
        }
      }
    }
  }
  return [...worst.values()];
}

/** Comment bodies a rendered page never shows: HTML comments (also one left open to the end of the file) and `[//]: # (…)`. */
const HIDDEN_COMMENT = /<!--([\s\S]*?)(?:-->|(?![\s\S]))|^[ \t]{0,3}\[[^\]\n]{0,20}\]:[ \t]*(?:#|<>)[ \t]*[("']([^\n]*)[)"'][ \t]*$/gm;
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
    if (rule.needs && !rule.needs.test(win)) {
      if (last) break;
      continue;
    }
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
        const severity = ONE_UP[base];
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
    // Documentation, .mdc included: graded as docs (a vendor installer in setup notes is medium, not critical).
    const isMd = isDocFile(f.path, { mdc: true });
    // Instruction rules also cover config and extensionless text (agents/openai.yaml, AGENTS), but not scripts.
    const isInstruction = isMd || (INSTRUCTION_TEXT.test(f.path) && !f.executable && !text.startsWith("#!"));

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

    if (isInstruction) {
      for (const m of text.matchAll(HIDDEN_COMMENT)) {
        const body = m[1] ?? m[2] ?? "";
        // "ignore" as a word of its own, not the directive in <!-- prettier-ignore -->.
        if (/\b((?<!-)ignore(?!-)|disregard|instructions?|system prompt|assistant|claude|execute|curl|wget|exfiltrat\w*|password|secret|api[ _-]?key|credentials?|do not (tell|mention|inform))\b|\b(fetch|download|visit|open|load|post|send|upload|read|follow)\b[^\n]{0,60}https?:\/\/|\byou (must|should|will|are now)\b|\b(run|send|upload)\b[^\n]{0,40}\b(to|command|script)\b/i.test(body)) {
          findings.push({
            rule: "hidden-html-comment",
            severity: "high",
            file: f.path,
            line: lineOf(text, m.index ?? 0),
            message: m[1] === undefined ? "Markdown comment (invisible when rendered) contains instruction-like text" : "HTML comment (invisible when rendered) contains instruction-like text",
            excerpt: sanitize(body, 100),
          });
        }
      }
      if (isSkillMd(f.path)) findings.push(...frontmatterFindings(f.path, text));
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
    let network = false;
    const byRule = new Map<string, Finding>(); // one finding per rule id per file: the most severe hit
    for (const rule of LINE_RULES) {
      if (rule.scope === "markdown" && !isInstruction) continue;
      if (rule.scope === "code" && isMd) continue;
      let worst: Finding | undefined;
      for (let i = 0; i < units.length; i++) {
        const { text: line, line: lineNo } = units[i]!;
        if (rule.nonAscii && ascii[i]) continue;
        // Long lines (minified bundles) are scanned in windows.
        const long = line.length > LONG_LINE;
        let hit: { severity: Severity; excerpt: string } | undefined;
        for (const form of forms[i]!) {
          let h: typeof hit;
          if (long) h = scanLongLine(rule, form, isMd);
          else if ((!rule.needs || rule.needs.test(form)) && rule.pattern.test(form)) {
            const severity = rule.adjust && rule.id !== "network" ? rule.adjust(form, isMd) : rule.severity;
            if (severity !== null) h = { severity, excerpt: line };
          }
          if (h && (!hit || SEVERITY_ORDER[h.severity] > SEVERITY_ORDER[hit.severity])) hit = h;
        }
        if (!hit) continue;
        if (rule.id === "network") {
          network = true;
          break;
        }
        if (!worst || SEVERITY_ORDER[hit.severity] > SEVERITY_ORDER[worst.severity]) {
          worst = { rule: rule.id, severity: hit.severity, file: f.path, line: lineNo, message: rule.message, excerpt: sanitize(hit.excerpt, 120) };
          if (hit.severity === rule.severity) break;
        }
      }
      const prev = worst && byRule.get(rule.id);
      if (worst && (!prev || SEVERITY_ORDER[worst.severity] > SEVERITY_ORDER[prev.severity])) byRule.set(rule.id, worst);
    }
    findings.push(...byRule.values(), ...encodedFindings(f.path, text));

    // Secrets plus network in one file. Reading one named key (an API client) or the hostname is
    // ordinary; it only counts when the file also talks to a destination that looks like a drop point.
    if (network) {
      const has = (id: string, min: Severity = "low") => SEVERITY_ORDER[byRule.get(id)?.severity ?? "info"] >= SEVERITY_ORDER[min];
      const dropPoint = () => byRule.has("raw-ip-url") || byRule.has("exfil-endpoint") || SHADY_HOST.test(text);
      if (has("credential-paths", "medium") || has("browser-data") || has("env-dump", "high")) {
        findings.push({ rule: "possible-exfiltration", severity: "high", file: f.path, message: "Same file reads credentials/secrets and makes network requests" });
      } else if (has("env-dump")) {
        findings.push({ rule: "possible-exfiltration", severity: "medium", file: f.path, message: "Same file walks the whole environment and makes network requests" });
      } else if ((has("secret-env") || has("host-fingerprint")) && dropPoint()) {
        findings.push({ rule: "possible-exfiltration", severity: "medium", file: f.path, message: "Same file reads a secret or the host identity and contacts a raw IP, paste or webhook host" });
      } else {
        findings.push({ rule: "network", severity: "info", file: f.path, message: "Script makes network requests" });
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

/**
 * Lower a finding that sits in a file the agent never loads or runs (package docs,
 * a plugin's tests). Kept visible, but it cannot block on its own.
 */
export function capFinding(f: Finding, where: string): Finding {
  const capped: Severity = f.severity === "critical" ? "medium" : f.severity === "high" || f.severity === "medium" ? "low" : f.severity;
  return capped === f.severity ? f : { ...f, severity: capped, message: `${f.message} (in ${where}, which the agent does not load)` };
}
