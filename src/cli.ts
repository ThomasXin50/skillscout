import { lstat, readdir, readFile, readlink, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";
import { parse as parseToml } from "smol-toml";
import { parseFrontmatter, hashFiles, LIMITS } from "./fetchSkill.js";
import { readLock } from "./install.js";
import { mcpConfigFile } from "./mcpConfig.js";
import { CLIENTS, type Client } from "./paths.js";
import { sanitize } from "./sanitize.js";
import { llmReview } from "./scan/llm.js";
import { scanFiles } from "./scan/rules.js";
import { decide } from "./verdict.js";
import { unpinnedPackage } from "./vetPlugin.js";
import type { Finding, LlmReview, LockEntry, RiskLevel, Verdict } from "./types.js";

const CODE_EXT = /\.(sh|bash|zsh|fish|py|js|mjs|cjs|ts|rb|pl|php|ps1|bat|cmd|go|rs|lua)$/i;

interface AuditResult {
  kind: "skill" | "mcp";
  /** The skill directory, or for an MCP server the directory of the config file in `file`. */
  dir: string;
  /** MCP servers only: the config file's name inside `dir`. */
  file?: string;
  /** The skill's name, or "mcp:<server name>". */
  name: string;
  verdict: Verdict;
  risk: RiskLevel;
  reasons: string[];
  findings: Finding[];
  llm: LlmReview;
  /** Against the lockfile. Absent when the skill is outside a client's skills folder. */
  lock?: LockState;
}

/** "missing" is for MCP servers only: pinned in the lockfile, gone from the client config. */
type LockState = "matches" | "modified" | "missing" | "unmanaged" | "lockfile-unreadable";

/** States that fail the run under --fail-on-drift: content no longer proven to be what was vetted. `mcp` is the wording for an MCP server. */
const DRIFT: Partial<Record<LockState, { rule: string; note: string; message: string; mcp?: string }>> = {
  modified: {
    rule: "lockfile-drift",
    note: "modified since install",
    message: "Skill content no longer matches the hash recorded in skillscout.lock.json (changed after it was vetted)",
    mcp: "MCP server config no longer runs what skillscout.lock.json pinned (its command, package version or URL changed after it was vetted)",
  },
  missing: {
    rule: "lockfile-drift",
    note: "missing from config",
    message: "MCP server is pinned in skillscout.lock.json but missing from the client config",
  },
  "lockfile-unreadable": {
    rule: "lockfile-unreadable",
    note: "lockfile unreadable",
    message: "skillscout.lock.json could not be read, so the skill cannot be checked against its vetted hash",
    mcp: "skillscout.lock.json could not be read, so the MCP server cannot be checked against its pinned version",
  },
};
const driftOf = (r: AuditResult) => {
  const d = r.lock && DRIFT[r.lock];
  return d && { ...d, message: (r.kind === "mcp" && d.mcp) || d.message };
};

/** <project>/.<client dir>/skills[/<name>] */
const SKILLS_PATH = /^(.*)\/\.(claude|agents|cursor)\/skills(?:\/([^/]+))?$/;
const CLIENT_OF = { claude: "claude", agents: "codex", cursor: "cursor" } as const;

const HELP = `skillscout audit [dir ...] [options]

Scan locally installed skills (default: whichever of ./.claude/skills, ./.agents/skills
and ./.cursor/skills exist) and report a verdict for each.
Each argument may be a skills directory (containing <name>/SKILL.md) or a single skill directory.
A symlinked skill is reported, not followed.

Also checks the MCP servers in the project's .mcp.json, .cursor/mcp.json and .codex/config.toml
(the project is the current directory, or the one a given <project>/.claude/skills style path
belongs to): servers pinned in the lockfile are compared with the config, and servers that
run an unpinned package (npx pkg, uvx pkg) get a "review" verdict.

Options:
  --format text|json|sarif   Output format (default: text)
  --fail-on block|review     Exit 1 if any skill reaches this verdict (default: block)
  --fail-on-drift            Exit 1 if a skill or MCP server in the lockfile was modified since
                             install (or the server is gone from the config), or the lockfile
                             cannot be read (unmanaged skills and servers don't count)
  --llm                      Also run the model review (needs ANTHROPIC_API_KEY; billed)
  -h, --help                 Show this help
`;

export async function runCli(argv: string[]): Promise<number> {
  const args = argv.slice(argv.indexOf("audit") + 1);
  let format = "text";
  let failOn: Verdict = "block";
  let llm = false;
  let failOnDrift = false;
  const dirs: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "-h" || a === "--help") {
      process.stdout.write(HELP);
      return 0;
    } else if (a === "--format") format = args[++i] ?? "text";
    else if (a === "--fail-on") failOn = (args[++i] ?? "block") as Verdict;
    else if (a === "--llm") llm = true;
    else if (a === "--fail-on-drift") failOnDrift = true;
    else if (a.startsWith("-")) return usage(`unknown option ${a}`); // a typo must not quietly drop a gate
    else dirs.push(a);
  }
  if (!["text", "json", "sarif"].includes(format)) return usage("--format must be text, json or sarif");
  if (!["block", "review"].includes(failOn)) return usage("--fail-on must be block or review");
  for (const d of dirs) {
    if (!(await stat(d).then((s) => s.isDirectory(), () => false))) return usage(`not a directory: ${d}`);
  }

  const defaults = [".claude/skills", ".agents/skills", ".cursor/skills"];
  const roots = (dirs.length ? dirs : (await Promise.all(defaults.map(async (d) => ((await exists(d)) ? d : undefined)))).filter((d): d is string => !!d)).map((d) => resolve(d));
  const results: AuditResult[] = [];
  for (const root of roots) {
    for (const dir of await skillDirs(root)) results.push(await auditSkill(dir, llm));
  }
  // MCP configs: of the current project by default, else of each project a given skills path sits in.
  const targets = new Map<string, [string, Client]>();
  if (!dirs.length) for (const c of CLIENTS) targets.set(c, [resolve("."), c]);
  for (const root of dirs.length ? roots : []) {
    const m = root.match(SKILLS_PATH);
    if (m) targets.set(`${m[1]}\0${m[2]}`, [m[1]!, CLIENT_OF[m[2] as keyof typeof CLIENT_OF]]);
  }
  for (const [project, client] of targets.values()) results.push(...(await auditMcp(project, client)));

  if (format === "json") process.stdout.write(JSON.stringify(results, null, 2) + "\n");
  else if (format === "sarif") process.stdout.write(JSON.stringify(toSarif(results, failOnDrift), null, 2) + "\n");
  else printText(results);

  const failing = results.filter((r) => r.verdict === "block" || (failOn === "review" && r.verdict === "review"));
  const drifted = failOnDrift && results.some((r) => r.lock && DRIFT[r.lock]);
  return failing.length || drifted ? 1 : 0;
}

function usage(problem: string): number {
  process.stderr.write(`skillscout audit: ${problem}\n\n${HELP}`);
  return 2;
}

/** Skill directories under a root, symlinked ones included (auditSkill reports those without following them). */
async function skillDirs(root: string): Promise<string[]> {
  if (await exists(join(root, "SKILL.md"))) return [root];
  const entries = await readdir(root, { withFileTypes: true }).catch(() => []);
  const out: string[] = [];
  for (const e of entries) if ((e.isDirectory() || e.isSymbolicLink()) && (await exists(join(root, e.name, "SKILL.md")))) out.push(join(root, e.name));
  return out.sort();
}

async function exists(p: string): Promise<boolean> {
  return lstat(p).then(() => true, () => false);
}

async function readSkillFiles(dir: string) {
  const files: { path: string; content: Buffer; executable: boolean }[] = [];
  const skipped: { path: string; reason: string }[] = [];
  let total = 0;
  async function walk(d: string) {
    for (const e of await readdir(d, { withFileTypes: true })) {
      const full = join(d, e.name);
      const rel = relative(dir, full);
      if (e.isSymbolicLink()) skipped.push({ path: rel, reason: "symlink" });
      else if (e.isDirectory()) await walk(full);
      else if (e.isFile()) {
        const st = await lstat(full);
        if (files.length >= LIMITS.maxFiles) skipped.push({ path: rel, reason: "file count limit" });
        else if (st.size > LIMITS.maxFileBytes) skipped.push({ path: rel, reason: "file too large" });
        else if (total + st.size > LIMITS.maxTotalBytes) skipped.push({ path: rel, reason: "total size limit" });
        else {
          total += st.size;
          files.push({ path: rel, content: await readFile(full), executable: (st.mode & 0o111) !== 0 });
        }
      }
    }
  }
  await walk(dir);
  return { files, skipped };
}

async function auditSkill(dir: string, useLlm: boolean): Promise<AuditResult> {
  // A symlinked skill can point anywhere, outside the repo included: report it instead of scanning the target as if it were here.
  if ((await lstat(dir)).isSymbolicLink()) {
    const target = sanitize(await readlink(dir).catch(() => "?"), 200);
    const findings: Finding[] = [{ rule: "not-scanned", severity: "medium", file: ".", message: `Not scanned: the skill directory is a symlink to ${target}` }];
    const llm: LlmReview = { status: "skipped", reason: "Symlinked skill directory; nothing was read." };
    return { kind: "skill", dir, name: sanitize(basename(dir), 100), ...decide({ staticFindings: findings, llm, partnerAudits: [], hasCode: false }), findings, llm, lock: await lockStatus(dir, []) };
  }
  const { files, skipped } = await readSkillFiles(dir);
  const md = files.find((f) => f.path === "SKILL.md");
  const fm = md ? parseFrontmatter(md.content.toString("utf8")) : {};
  const name = sanitize(fm.name ?? dir.split("/").pop(), 100);
  const findings = scanFiles(files);
  for (const s of skipped) findings.push({ rule: "not-scanned", severity: "medium", file: s.path, message: `Not scanned: ${s.reason}` });
  const codeFiles = files.filter((f) => f.executable || CODE_EXT.test(f.path)).map((f) => f.path);
  const llm: LlmReview = useLlm
    ? await llmReview({ kind: "skill", name, description: sanitize(fm.description, 1200), files })
    : { status: "skipped", reason: "Model review not requested (--llm)." };
  // In CI the static rules are the gate; missing model review alone should not fail a build.
  const { verdict, risk, reasons } = decide({
    staticFindings: findings,
    llm,
    partnerAudits: [],
    hasCode: useLlm && codeFiles.length > 0,
    codeNote: `${codeFiles.length} code file(s)`,
    codeFiles,
  });
  return { kind: "skill", dir, name, verdict, risk, reasons, findings: [...findings, ...(llm.findings ?? [])], llm: { ...llm, findings: undefined }, lock: await lockStatus(dir, files) };
}

async function lockStatus(dir: string, files: { path: string; content: Buffer }[]): Promise<LockState | undefined> {
  // <project>/<client dir>/skills/<name> -> that client's project lockfile
  const m = dir.match(SKILLS_PATH);
  if (!m?.[3]) return undefined;
  const client = CLIENT_OF[m[2] as keyof typeof CLIENT_OF];
  let lock: Awaited<ReturnType<typeof readLock>>;
  try {
    lock = await readLock("project", m[1]!, client);
  } catch {
    // A corrupt lockfile proves nothing about any skill under it; say so instead of "unmanaged".
    return "lockfile-unreadable";
  }
  const entry = lock.entries[`skill:${m[3]}`];
  if (!entry) return "unmanaged";
  return hashFiles(files) === entry.contentHash ? "matches" : "modified";
}

/** Whether a client config entry still runs what the lockfile pinned. The expected shapes are the ones vetMcp's install plans write. */
function mcpLockState(e: LockEntry, cfg: McpEntry | undefined): LockState {
  if (!cfg || typeof cfg !== "object") return "missing";
  const type = e.path.slice(0, e.path.indexOf(":"));
  const id = e.path.slice(type.length + 1);
  const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
  // Arguments after the package or image go to the server itself, so users may add their own there; what comes before must be as installed.
  const startsWith = (want: string[]) => want.every((w, i) => args[i] === w);
  const same =
    type === "remote"
      ? cfg.url === id
      : type === "npm"
        ? cfg.command === "npx" && startsWith(["-y", `${id}@${e.sha}`])
        : type === "pypi"
          ? cfg.command === "uvx" && startsWith([`${id}==${e.sha}`])
          : type === "oci" && cfg.command === "docker" && args[0] === "run" && args.includes(/[:@]/.test(id) ? id : `${id}:${e.sha}`);
  return same ? "matches" : "modified";
}

type McpEntry = { command?: unknown; args?: unknown; url?: unknown };

/**
 * One result per MCP server in a client's config or pinned in its lockfile.
 * The home directory stands for user scope (~/.claude.json and so on), as `audit ~/.claude/skills` does for skills.
 */
async function auditMcp(project: string, client: Client): Promise<AuditResult[]> {
  const scope = project === homedir() ? "user" : "project";
  const path = mcpConfigFile(scope, project, client);
  const llm: LlmReview = { status: "skipped", reason: "MCP config entries get no model review." };
  const result = (name: string, findings: Finding[], lock: LockState | undefined): AuditResult => ({
    kind: "mcp",
    dir: dirname(path),
    file: basename(path),
    name,
    ...decide({ staticFindings: findings, llm, partnerAudits: [], hasCode: false }),
    findings,
    llm,
    lock,
  });

  let pinned: Record<string, LockEntry> | undefined; // stays undefined when the lockfile is unreadable
  try {
    pinned = Object.fromEntries(Object.entries((await readLock(scope, project, client)).entries).filter(([k, e]) => e.kind === "mcp" && k.startsWith("mcp:")));
  } catch {
    /* reported per server below */
  }
  let servers: Record<string, McpEntry> = {};
  const text = await readFile(path, "utf8").catch(() => undefined);
  if (text !== undefined) {
    try {
      const doc = (client === "codex" ? parseToml(text) : JSON.parse(text)) as Record<string, unknown> | null;
      const s = doc?.[client === "codex" ? "mcp_servers" : "mcpServers"];
      if (s && typeof s === "object") servers = s as Record<string, McpEntry>;
    } catch {
      // Nothing in it can be checked; if the lockfile pins servers here, that is drift, not a pass.
      const f: Finding = { rule: "mcp-config-unreadable", severity: "medium", file: basename(path), message: "MCP config could not be parsed, so its servers were not checked" };
      return [result(`mcp:${basename(path)}`, [f], !pinned ? "lockfile-unreadable" : Object.keys(pinned).length ? "modified" : undefined)];
    }
  }

  const names = new Set([...Object.keys(servers), ...Object.keys(pinned ?? {}).map((k) => k.slice("mcp:".length))]);
  return [...names].sort().map((name) => {
    const cfg = servers[name];
    const findings: Finding[] = [];
    const pkg = cfg && typeof cfg === "object" ? unpinnedPackage(cfg.command, Array.isArray(cfg.args) ? cfg.args : []) : undefined;
    if (pkg) {
      findings.push({ rule: "unpinned-mcp-package", severity: "medium", file: basename(path), message: `MCP server "${sanitize(name, 40)}" runs an unpinned package; what it downloads can change at any time`, excerpt: sanitize(pkg, 80) });
    }
    const entry = pinned?.[`mcp:${name}`];
    return result(`mcp:${sanitize(name, 60)}`, findings, !pinned ? "lockfile-unreadable" : entry ? mcpLockState(entry, cfg) : "unmanaged");
  });
}

function printText(all: AuditResult[]) {
  if (!all.some((r) => r.kind === "skill")) process.stdout.write("No skills found.\n");
  for (const r of all) {
    const drift = driftOf(r);
    const mark = r.verdict === "allow" ? "ok   " : r.verdict === "review" ? "REVIEW" : "BLOCK";
    process.stdout.write(`${mark.padEnd(6)} ${r.name}  (${join(r.dir, r.file ?? "")})${drift ? `  [${drift.note}]` : ""}\n`);
    for (const f of r.findings.filter((x) => x.severity !== "info")) {
      process.stdout.write(`         ${f.severity.padEnd(8)} ${f.rule}  ${f.file}${f.line ? ":" + f.line : ""}  ${f.message}\n`);
    }
  }
  for (const [kind, label] of [["skill", "skill(s)"], ["mcp", "MCP server(s)"]] as const) {
    const results = all.filter((r) => r.kind === kind);
    if (!results.length) continue;
    const n = (v: Verdict) => results.filter((r) => r.verdict === v).length;
    process.stdout.write(`\n${results.length} ${label}: ${n("allow")} ok, ${n("review")} review, ${n("block")} block\n`);
    const count = (s: LockState) => results.filter((r) => r.lock === s).length;
    if (count("modified")) process.stdout.write(`${count("modified")} ${label} modified since install\n`);
    if (count("missing")) process.stdout.write(`${count("missing")} ${label} in the lockfile but missing from the config\n`);
    if (count("lockfile-unreadable")) process.stdout.write(`${count("lockfile-unreadable")} ${label} could not be checked: lockfile unreadable\n`);
  }
}

function toSarif(results: AuditResult[], failOnDrift = false) {
  const level = (s: string) => (s === "critical" || s === "high" ? "error" : s === "medium" ? "warning" : "note");
  const rules = new Map<string, { id: string; shortDescription: { text: string } }>();
  const driftResults = results.flatMap((r) => {
    const drift = driftOf(r);
    if (!drift) return [];
    if (!rules.has(drift.rule)) rules.set(drift.rule, { id: drift.rule, shortDescription: { text: drift.message } });
    return [
      {
        ruleId: drift.rule,
        level: failOnDrift ? "error" : "warning",
        message: { text: `[${r.name}] ${drift.message}` },
        properties: { skill: r.name, verdict: r.verdict, lock: r.lock },
        locations: [{ physicalLocation: { artifactLocation: { uri: relative(process.cwd(), join(r.dir, r.file ?? "SKILL.md")) } } }],
      },
    ];
  });
  const findingResults = results.flatMap((r) =>
    r.findings
      .filter((f) => f.severity !== "info")
      .map((f) => {
        if (!rules.has(f.rule)) rules.set(f.rule, { id: f.rule, shortDescription: { text: f.message } });
        return {
          ruleId: f.rule,
          level: level(f.severity),
          message: { text: `[${r.name}] ${f.message}${f.excerpt ? `: ${f.excerpt}` : ""}` },
          properties: { severity: f.severity, skill: r.name, verdict: r.verdict },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: relative(process.cwd(), join(r.dir, f.file)) },
                ...(f.line ? { region: { startLine: f.line } } : {}),
              },
            },
          ],
        };
      }),
  );
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{ tool: { driver: { name: "skillscout", informationUri: "https://github.com", rules: [...rules.values()] } }, results: [...findingResults, ...driftResults] }],
  };
}
