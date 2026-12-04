import { createHash } from "node:crypto";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { parse as parseYaml } from "yaml";
import { getRawFile, getTree, resolveCommit, type TreeEntry } from "./sources/github.js";
import { isSkillMd } from "./fileKind.js";
import { cacheDir } from "./paths.js";
import type { FetchedSkill, SkillFile, SkillRef } from "./types.js";

export const LIMITS = {
  maxFiles: 300,
  maxFileBytes: 1_000_000,
  maxTotalBytes: 5_000_000,
};

/**
 * Fetch a skill directory at a pinned commit into a quarantine directory.
 * Nothing fetched here is ever executed or loaded into the agent's context;
 * it is only read by the scanners and, after approval, copied on install.
 */
export async function fetchSkill(ref: SkillRef): Promise<FetchedSkill> {
  const sha = await resolveCommit(ref.owner, ref.repo, ref.ref);
  const tree = await getTree(ref.owner, ref.repo, sha);
  const path = ref.path ?? (await locateSkillDir(ref, sha, tree));

  const prefix = path ? path + "/" : "";
  const entries = tree.filter((e) => e.type === "blob" && (path === "" ? true : e.path.startsWith(prefix)));
  if (!entries.some((e) => e.path === `${prefix}SKILL.md`)) {
    throw new Error(`No SKILL.md found at ${ref.owner}/${ref.repo}:${path || "(root)"}@${sha.slice(0, 12)}`);
  }

  // Root-level skills: do not slurp the whole repo, only the skill-shaped parts.
  const scoped =
    path === "" ? entries.filter((e) => !e.path.includes("/") || /^(scripts|references|assets|templates)\//.test(e.path)) : entries;

  const skipped: { path: string; reason: string }[] = [];
  const wanted: { e: TreeEntry; rel: string }[] = [];
  let total = 0;
  for (const e of scoped.sort((a, b) => a.path.localeCompare(b.path))) {
    const rel = e.path.slice(prefix.length);
    if (wanted.length >= LIMITS.maxFiles) skipped.push({ path: rel, reason: "file count limit" });
    else if ((e.size ?? 0) > LIMITS.maxFileBytes) skipped.push({ path: rel, reason: `file larger than ${LIMITS.maxFileBytes} bytes` });
    else if (total + (e.size ?? 0) > LIMITS.maxTotalBytes) skipped.push({ path: rel, reason: "total size limit" });
    else if (e.mode === "120000") skipped.push({ path: rel, reason: "symlink" });
    else {
      total += e.size ?? 0;
      wanted.push({ e, rel });
    }
  }
  const files: SkillFile[] = await mapLimit(wanted, 8, async ({ e, rel }) => {
    const content = await getRawFile(ref.owner, ref.repo, sha, e.path, LIMITS.maxFileBytes);
    return { path: rel, size: content.length, executable: e.mode === "100755", content };
  });

  const contentHash = hashFiles(files);
  const quarantineDir = join(cacheDir(), "quarantine", `${ref.owner}__${ref.repo}__${sha.slice(0, 12)}`, path || "_root");
  await rm(quarantineDir, { recursive: true, force: true });
  for (const f of files) {
    const dest = join(quarantineDir, f.path);
    await mkdir(dirname(dest), { recursive: true });
    await writeFile(dest, f.content, { mode: 0o644 }); // never executable in quarantine
  }

  return { ref, sha, path, files, skipped, contentHash, quarantineDir };
}

export async function mapLimit<T, R>(items: T[], limit: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (i < items.length) {
        const idx = i++;
        out[idx] = await fn(items[idx]!);
      }
    }),
  );
  return out;
}

export function hashFiles(files: { path: string; content: Buffer }[]): string {
  const h = createHash("sha256");
  for (const f of [...files].sort((a, b) => a.path.localeCompare(b.path))) {
    h.update(f.path).update("\0").update(createHash("sha256").update(f.content).digest()).update("\0");
  }
  return "sha256:" + h.digest("hex");
}

async function locateSkillDir(ref: SkillRef, sha: string, tree: TreeEntry[]): Promise<string> {
  const skillMds = tree.filter((e) => e.type === "blob" && isSkillMd(e.path)).map((e) => e.path);
  if (skillMds.length === 0) throw new Error(`${ref.owner}/${ref.repo} contains no SKILL.md files`);
  const dirOf = (p: string) => p.replace(/\/?SKILL\.md$/, "");
  const base = (p: string) => dirOf(p).split("/").pop() ?? "";
  const want = ref.skill.toLowerCase();

  const byDir = skillMds.filter((p) => base(p).toLowerCase() === want).sort((a, b) => a.length - b.length);
  if (byDir[0]) return dirOf(byDir[0]);

  // Fall back to matching frontmatter `name:` (bounded).
  for (const p of skillMds.slice(0, 40)) {
    const buf = await getRawFile(ref.owner, ref.repo, sha, p, 200_000);
    const fm = parseFrontmatter(buf.toString("utf8"));
    if (String(fm.name ?? "").toLowerCase() === want) return dirOf(p);
  }
  if (skillMds.length === 1 && skillMds[0] === "SKILL.md") return "";
  throw new Error(`Could not find a skill named "${ref.skill}" in ${ref.owner}/${ref.repo}`);
}

export function parseFrontmatter(text: string): Record<string, unknown> {
  const m = text.match(/^\uFEFF?---\r?\n([\s\S]*?)\r?\n---/);
  if (!m) return {};
  try {
    const v = parseYaml(m[1]!);
    return v && typeof v === "object" ? (v as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}
