import { lstat, readdir, readFile } from "node:fs/promises";
import { join, relative, resolve } from "node:path";
import { parseFrontmatter, hashFiles, LIMITS } from "./fetchSkill.js";
import { readLock } from "./install.js";
import { sanitize } from "./sanitize.js";
import { llmReview } from "./scan/llm.js";
import { scanFiles } from "./scan/rules.js";
import { decide } from "./verdict.js";
import type { Finding, LlmReview, RiskLevel, Verdict } from "./types.js";

const CODE_EXT = /\.(sh|bash|zsh|fish|py|js|mjs|cjs|ts|rb|pl|php|ps1|bat|cmd|go|rs|lua)$/i;

interface AuditResult {
  dir: string;
  name: string;
  verdict: Verdict;
  risk: RiskLevel;
  reasons: string[];
  findings: Finding[];
  llm: LlmReview;
  lock?: "matches" | "modified" | "unmanaged";
}

const HELP = `skillscout audit [dir ...] [options]

Scan locally installed skills (default: whichever of ./.claude/skills, ./.agents/skills
and ./.cursor/skills exist) and report a verdict for each.
Each argument may be a skills directory (containing <name>/SKILL.md) or a single skill directory.

Options:
  --format text|json|sarif   Output format (default: text)
  --fail-on block|review     Exit 1 if any skill reaches this verdict (default: block)
  --llm                      Also run the model review (needs ANTHROPIC_API_KEY; billed)
  -h, --help                 Show this help
`;

export async function runCli(argv: string[]): Promise<number> {
  const args = argv.slice(argv.indexOf("audit") + 1);
  let format = "text";
  let failOn: Verdict = "block";
  let llm = false;
  const dirs: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "-h" || a === "--help") {
      process.stdout.write(HELP);
      return 0;
    } else if (a === "--format") format = args[++i] ?? "text";
    else if (a === "--fail-on") failOn = (args[++i] ?? "block") as Verdict;
    else if (a === "--llm") llm = true;
    else dirs.push(a);
  }
  if (!["text", "json", "sarif"].includes(format) || !["block", "review"].includes(failOn)) {
    process.stderr.write(HELP);
    return 2;
  }

  const defaults = [".claude/skills", ".agents/skills", ".cursor/skills"];
  const roots = dirs.length ? dirs : (await Promise.all(defaults.map(async (d) => ((await exists(d)) ? d : undefined)))).filter((d): d is string => !!d);
  const results: AuditResult[] = [];
  for (const root of roots) {
    for (const dir of await skillDirs(resolve(root))) results.push(await auditSkill(dir, llm));
  }

  if (format === "json") process.stdout.write(JSON.stringify(results, null, 2) + "\n");
  else if (format === "sarif") process.stdout.write(JSON.stringify(toSarif(results), null, 2) + "\n");
  else printText(results);

  const failing = results.filter((r) => r.verdict === "block" || (failOn === "review" && r.verdict === "review"));
  return failing.length ? 1 : 0;
}

async function skillDirs(root: string): Promise<string[]> {
  if (await exists(join(root, "SKILL.md"))) return [root];
  const entries = await readdir(root, { withFileTypes: true }).catch(() => []);
  const out: string[] = [];
  for (const e of entries) if (e.isDirectory() && (await exists(join(root, e.name, "SKILL.md")))) out.push(join(root, e.name));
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
  return { dir, name, verdict, risk, reasons, findings: [...findings, ...(llm.findings ?? [])], llm: { ...llm, findings: undefined }, lock: await lockStatus(dir, files) };
}

async function lockStatus(dir: string, files: { path: string; content: Buffer }[]): Promise<AuditResult["lock"]> {
  // <project>/<client dir>/skills/<name> -> that client's project lockfile
  const m = dir.match(/^(.*)\/\.(claude|agents|cursor)\/skills\/([^/]+)$/);
  if (!m) return undefined;
  const client = ({ claude: "claude", agents: "codex", cursor: "cursor" } as const)[m[2] as "claude" | "agents" | "cursor"];
  const lock = await readLock("project", m[1]!, client);
  const entry = lock.entries[`skill:${m[3]}`];
  if (!entry) return "unmanaged";
  return hashFiles(files) === entry.contentHash ? "matches" : "modified";
}

function printText(results: AuditResult[]) {
  if (!results.length) {
    process.stdout.write("No skills found.\n");
    return;
  }
  for (const r of results) {
    const mark = r.verdict === "allow" ? "ok   " : r.verdict === "review" ? "REVIEW" : "BLOCK";
    process.stdout.write(`${mark.padEnd(6)} ${r.name}  (${r.dir})${r.lock === "modified" ? "  [modified since install]" : ""}\n`);
    for (const f of r.findings.filter((x) => x.severity !== "info")) {
      process.stdout.write(`         ${f.severity.padEnd(8)} ${f.rule}  ${f.file}${f.line ? ":" + f.line : ""}  ${f.message}\n`);
    }
  }
  const n = (v: Verdict) => results.filter((r) => r.verdict === v).length;
  process.stdout.write(`\n${results.length} skill(s): ${n("allow")} ok, ${n("review")} review, ${n("block")} block\n`);
}

function toSarif(results: AuditResult[]) {
  const level = (s: string) => (s === "critical" || s === "high" ? "error" : s === "medium" ? "warning" : "note");
  const rules = new Map<string, { id: string; shortDescription: { text: string } }>();
  const sarifResults = results.flatMap((r) =>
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
    runs: [{ tool: { driver: { name: "skillscout", informationUri: "https://github.com", rules: [...rules.values()] } }, results: sarifResults }],
  };
}
