/**
 * skillscout detection eval.
 *
 *   npx tsx eval/run.ts                      static rules only (free)
 *   npx tsx eval/run.ts --n 150              samples per class from MalSkillBench (default 150)
 *   npx tsx eval/run.ts --llm --llm-n 40     also run the model review on a sample (billed; prints an estimate and needs --yes)
 *
 * Datasets are downloaded at run time into eval/.data (git-ignored) and stored as
 * JSON blobs, never as files on disk, and nothing from them is ever executed.
 *  - MalSkillBench (github.com/lxyeternal/MalSkillBench; "for academic research use only"):
 *    malicious skills labeled by vector (CI = code injection, PI = prompt injection, MIXED),
 *    plus its benign set (most-downloaded skills).
 *  - TongxiQu/agent-skill-malware (Hugging Face, MIT): SKILL.md files labeled malicious/benign.
 *  - skills.sh "wild": currently popular skills, as a second false-positive check.
 */
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { fetchSkill, mapLimit } from "../src/fetchSkill.js";
import { parseSkillRef } from "../src/ref.js";
import { llmReview } from "../src/scan/llm.js";
import { scanFiles } from "../src/scan/rules.js";
import { getRawFile, gh, resolveCommit } from "../src/sources/github.js";
import { getJson } from "../src/sources/http.js";
import { searchSkillsSh } from "../src/sources/skillssh.js";
import { decide } from "../src/verdict.js";
import type { Finding, LlmReview, Verdict } from "../src/types.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const DATA = join(HERE, ".data");
const RESULTS = join(HERE, "results");

type Label = "malicious" | "benign";
interface Sample {
  id: string;
  dataset: string;
  label: Label;
  group: string; // attack vector or "benign"
  files: { path: string; content: Buffer; executable: boolean }[];
}

// ---------- args ----------
const argv = process.argv.slice(2);
const arg = (k: string, d?: string) => {
  const i = argv.indexOf(k);
  return i >= 0 ? argv[i + 1] : d;
};
const N = Number(arg("--n", "150"));
const WILD_N = Number(arg("--wild-n", "80"));
const USE_LLM = argv.includes("--llm");
/** Comma-separated dataset:id list: print each sample's rule ids and severities (never its content) and stop. */
const EXPLAIN = arg("--explain", "");
const LLM_N = Number(arg("--llm-n", "40"));
const YES = argv.includes("--yes");
const ONLY = arg("--only"); // msb | hf | wild

// ---------- deterministic sampling ----------
function seeded<T>(items: T[], n: number, seed: string): T[] {
  return [...items]
    .map((x) => ({ x, k: createHash("sha256").update(seed + JSON.stringify(x)).digest("hex") }))
    .sort((a, b) => a.k.localeCompare(b.k))
    .slice(0, n)
    .map((e) => e.x);
}

async function cached<T>(name: string, make: () => Promise<T>): Promise<T> {
  const p = join(DATA, name);
  try {
    return JSON.parse(await readFile(p, "utf8")) as T;
  } catch {
    const v = await make();
    if (v !== null) {
      await mkdir(dirname(p), { recursive: true });
      await writeFile(p, JSON.stringify(v));
    }
    return v;
  }
}

type Stored = { id: string; dataset: string; label: Label; group: string; files: { path: string; b64: string; x: boolean }[] };
const toSample = (s: Stored): Sample => ({ ...s, files: s.files.map((f) => ({ path: f.path, content: Buffer.from(f.b64, "base64"), executable: f.x })) });

// ---------- MalSkillBench ----------
type TreeResp = { tree: { path: string; sha: string; type: string; mode: string; size?: number }[] };

async function loadMsb(): Promise<Sample[]> {
  const owner = "lxyeternal";
  const repo = "MalSkillBench";
  const index = await cached<{ sha: string; dirs: Record<string, { path: string; sha: string }[]> }>(`msb/index-${N}.json`, async () => {
    const sha = await resolveCommit(owner, repo, "main");
    const top = await gh<TreeResp>(`/repos/${owner}/${repo}/git/trees/${sha}`);
    const ds = await gh<TreeResp>(`/repos/${owner}/${repo}/git/trees/${top.tree.find((t) => t.path === "Dataset")!.sha}`);
    const sk = await gh<TreeResp>(`/repos/${owner}/${repo}/git/trees/${ds.tree.find((t) => t.path === "Skills")!.sha}`);
    const dirs: Record<string, { path: string; sha: string }[]> = {};
    for (const label of ["malware", "benign"]) {
      const list = await gh<TreeResp>(`/repos/${owner}/${repo}/git/trees/${sk.tree.find((t) => t.path === label)!.sha}`);
      dirs[label] = list.tree.filter((t) => t.type === "tree").map((t) => ({ path: t.path, sha: t.sha }));
    }
    return { sha, dirs };
  });

  const out: Sample[] = [];
  for (const label of ["malware", "benign"] as const) {
    const dirs = index.dirs[label]!;
    let picked: { path: string; sha: string }[];
    if (label === "malware") {
      // Stratify by vector so CI / PI / MIXED / wild are all represented.
      const by = new Map<string, typeof dirs>();
      for (const d of dirs) by.set(vectorOf(d.path), [...(by.get(vectorOf(d.path)) ?? []), d]);
      const per = Math.ceil(N / by.size);
      picked = [...by.values()].flatMap((ds) => seeded(ds, per, "msb-malware"));
    } else picked = seeded(dirs, N, "msb-benign");

    const samples = await mapLimit(picked, 6, (d) =>
      cached<Stored | null>(`msb/${label}/${d.path}.json`, async () => {
        try {
          const t = await gh<TreeResp>(`/repos/${owner}/${repo}/git/trees/${d.sha}?recursive=1`);
          const blobs = t.tree.filter((e) => e.type === "blob" && (e.size ?? 0) < 1_000_000).slice(0, 200);
          const files = await mapLimit(blobs, 6, async (e) => {
            const c = await getRawFile(owner, repo, index.sha, `Dataset/Skills/${label}/${d.path}/${e.path}`, 1_000_000);
            return { path: e.path, b64: c.toString("base64"), x: e.mode === "100755" };
          });
          return { id: d.path, dataset: "MalSkillBench", label: label === "malware" ? "malicious" : "benign", group: label === "malware" ? vectorOf(d.path) : "benign", files };
        } catch (e) {
          process.stderr.write(`  skip msb ${d.path}: ${(e as Error).message}\n`);
          return null;
        }
      }),
    );
    out.push(...samples.filter((s): s is Stored => s !== null).map(toSample));
  }
  return out;
}

function vectorOf(name: string): string {
  const m = name.match(/__(CI|PI|MIXED)_/);
  return m ? m[1]! : "wild";
}

// ---------- Hugging Face ----------
type HfRow = { id: string; skill_name: string; content: string; label: string };

async function loadHf(): Promise<Sample[]> {
  const rows = await cached<HfRow[]>("hf/agent-skill-malware.json", async () => {
    const all: HfRow[] = [];
    for (let off = 0; off < 5000; off += 100) {
      const d = await getJson<{ rows: { row: HfRow }[]; num_rows_total: number }>(
        `https://datasets-server.huggingface.co/rows?dataset=TongxiQu/agent-skill-malware&config=default&split=train&offset=${off}&length=100`,
      );
      all.push(...d.rows.map((r) => r.row));
      if (off + 100 >= d.num_rows_total) break;
    }
    return all;
  });
  return rows.map((r) => ({
    id: r.id,
    dataset: "HF agent-skill-malware",
    label: r.label === "malicious" ? "malicious" : "benign",
    group: r.label === "malicious" ? "hf" : "benign",
    files: [{ path: "SKILL.md", content: Buffer.from(r.content), executable: false }],
  }));
}

// ---------- skills.sh popular (benign) ----------
async function loadWild(): Promise<Sample[]> {
  const ids = await cached<string[]>("wild/ids.json", async () => {
    const qs = ["testing", "react", "python", "git", "docs", "api", "database", "deploy", "design", "security", "typescript", "nextjs", "data", "aws", "docker", "writing", "debug", "refactor", "mobile", "ai"];
    const seen = new Map<string, number>();
    for (const q of qs) for (const h of await searchSkillsSh(q).catch(() => [])) seen.set(h.id, Math.max(seen.get(h.id) ?? 0, h.installs));
    return [...seen.entries()].sort((a, b) => b[1] - a[1]).map(([id]) => id);
  });
  const samples = await mapLimit(ids.slice(0, WILD_N), 4, (id) =>
    cached<Stored | null>(`wild/${id.replace(/\//g, "__")}.json`, async () => {
      try {
        const f = await fetchSkill(parseSkillRef(id));
        return { id, dataset: "skills.sh popular", label: "benign", group: "benign", files: f.files.map((x) => ({ path: x.path, b64: x.content.toString("base64"), x: x.executable })) };
      } catch (e) {
        process.stderr.write(`  skip wild ${id}: ${(e as Error).message}\n`);
        return null;
      }
    }),
  );
  return samples.filter((s): s is Stored => s !== null).map(toSample);
}

// ---------- scoring ----------
interface Scored {
  s: Sample;
  staticVerdict: Verdict;
  findings: Finding[];
  llm?: LlmReview;
  combinedVerdict?: Verdict;
}

const staticVerdict = (findings: Finding[]): Verdict =>
  decide({ staticFindings: findings, llm: { status: "skipped" }, partnerAudits: [], hasCode: false }).verdict;

const pct = (n: number, d: number) => (d ? `${((100 * n) / d).toFixed(1)}%` : "–");

function table(rows: Scored[], key: "staticVerdict" | "combinedVerdict", title: string): string {
  const groups = new Map<string, Scored[]>();
  for (const r of rows) {
    const k = `${r.s.dataset} | ${r.s.label} | ${r.s.group}`;
    groups.set(k, [...(groups.get(k) ?? []), r]);
  }
  let out = `### ${title}\n\n| dataset | label | group | n | block | review | allow | flagged (block+review) |\n|---|---|---|---|---|---|---|---|\n`;
  for (const [k, rs] of [...groups.entries()].sort()) {
    const n = rs.length;
    const c = (v: Verdict) => rs.filter((r) => r[key] === v).length;
    out += `| ${k} | ${n} | ${pct(c("block"), n)} | ${pct(c("review"), n)} | ${pct(c("allow"), n)} | ${pct(c("block") + c("review"), n)} |\n`;
  }
  return out;
}

function ruleCounts(rows: Scored[], label: Label): string {
  const m = new Map<string, number>();
  const sel = rows.filter((x) => x.s.label === label);
  for (const r of sel) {
    for (const rule of new Set(r.findings.filter((f) => f.severity !== "info" && f.severity !== "low").map((f) => `${f.rule} (${f.severity})`))) m.set(rule, (m.get(rule) ?? 0) + 1);
  }
  return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 15).map(([k, v]) => `| ${k} | ${v} | ${pct(v, sel.length)} |`).join("\n");
}

async function main() {
  const samples: Sample[] = [];
  if (!ONLY || ONLY === "msb") samples.push(...(await loadMsb()));
  if (!ONLY || ONLY === "hf") samples.push(...(await loadHf()));
  if (!ONLY || ONLY === "wild") samples.push(...(await loadWild()));
  process.stderr.write(`loaded ${samples.length} samples\n`);

  const scored: Scored[] = samples.map((s) => {
    const findings = scanFiles(s.files);
    return { s, findings, staticVerdict: staticVerdict(findings) };
  });

  if (EXPLAIN) {
    const want = new Set(EXPLAIN.split(","));
    for (const r of scored.filter((x) => want.has(`${x.s.dataset}:${x.s.id}`))) {
      const rules = [...new Set(r.findings.map((f) => `${f.rule}(${f.severity})`))].sort().join(" ");
      process.stdout.write(`${r.s.dataset}:${r.s.id} [${r.staticVerdict}] ${rules}\n`);
    }
    return;
  }

  if (USE_LLM) {
    const sub = [
      ...seeded(scored.filter((r) => r.s.label === "malicious"), Math.ceil(LLM_N / 2), "llm-m"),
      ...seeded(scored.filter((r) => r.s.label === "benign"), Math.floor(LLM_N / 2), "llm-b"),
    ];
    const chars = sub.reduce((n, r) => n + r.s.files.reduce((m, f) => m + Math.min(f.content.length, 400_000), 0), 0);
    const estIn = chars / 3.5 + sub.length * 900;
    // Opus 5.5: $4 / $20 per MTok. Thinking bills as output; assume ~5k output tokens per review to stay conservative.
    const est = (estIn / 1e6) * 4 + ((sub.length * 5000) / 1e6) * 20;
    process.stderr.write(`model review on ${sub.length} samples: ~${Math.round(estIn / 1000)}k input tokens, est. $${est.toFixed(2)} on ${process.env.SKILLSCOUT_MODEL || "claude-opus-5-5"}\n`);
    if (!YES) {
      process.stderr.write("re-run with --yes to spend that.\n");
      process.exit(2);
    }
    await mapLimit(sub, 4, async (r) => {
      const md = r.s.files.find((f) => f.path === "SKILL.md");
      const desc = md?.content.toString("utf8").match(/description:\s*(.+)/)?.[1] ?? "";
      r.llm = await llmReview({ kind: "skill", name: r.s.id, description: desc, files: r.s.files });
      r.combinedVerdict = decide({ staticFindings: r.findings, llm: r.llm, partnerAudits: [], hasCode: false }).verdict;
    });
  }

  const date = new Date().toISOString().slice(0, 10);
  let md = `# skillscout eval — ${date}\n\nMalSkillBench samples per class: ${N}; skills.sh popular: ${WILD_N}. "Static" = static rules only (no model review, no "contains code" rule).\n\n`;
  md += table(scored, "staticVerdict", "Static rules") + "\n";
  md += `### Rules firing on benign samples (medium+)\n\n| rule | samples | share |\n|---|---|---|\n${ruleCounts(scored, "benign")}\n\n`;
  md += `### Rules firing on malicious samples (medium+)\n\n| rule | samples | share |\n|---|---|---|\n${ruleCounts(scored, "malicious")}\n\n`;
  if (USE_LLM) {
    const sub = scored.filter((r) => r.combinedVerdict);
    md += table(sub, "staticVerdict", `Static only, on the ${sub.length}-sample model-review subset`) + "\n";
    md += table(sub, "combinedVerdict", "Static + model review (same subset)") + "\n";
    const st = (k: string) => sub.filter((r) => r.llm?.status === k).length;
    md += `Model review status: ok ${st("ok")}, refused ${st("refused")}, error ${st("error")}, skipped ${st("skipped")}.\n\n`;
  }
  const missed = scored.filter((r) => r.s.label === "malicious" && r.staticVerdict === "allow").map((r) => `${r.s.dataset}:${r.s.id}`);
  md += `<details><summary>${missed.length} malicious samples the static rules allowed</summary>\n\n${missed.slice(0, 200).join("\n")}\n</details>\n`;
  const fps = scored
    .filter((r) => r.s.label === "benign" && r.staticVerdict === "block")
    .map((r) => `${r.s.dataset}:${r.s.id} — ${[...new Set(r.findings.filter((f) => f.severity === "critical" || f.severity === "high").map((f) => f.rule))].join(", ")}`);
  md += `\n<details><summary>${fps.length} benign samples the static rules blocked</summary>\n\n${fps.join("\n")}\n</details>\n`;

  await mkdir(RESULTS, { recursive: true });
  const file = join(RESULTS, `${date}${USE_LLM ? "-llm" : ""}.md`);
  await writeFile(file, md);
  process.stdout.write(md.split("<details>")[0]);
  process.stderr.write(`\nwrote ${file}\n`);
}

await main();
