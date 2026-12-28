import { createHash } from "node:crypto";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { parse as parseYaml } from "yaml";
import { getRawFile, getTree, resolveCommit, type TreeEntry } from "./sources/github.js";
import { isCodeFile, isDocFile, isSkillMd } from "./fileKind.js";
import { cacheDir } from "./paths.js";
import { sanitize } from "./sanitize.js";
import type { FetchedSkill, Finding, SkillFile, SkillRef } from "./types.js";

export const LIMITS = {
  maxFiles: 2000,
  maxFileBytes: 1_000_000,
  maxTotalBytes: 30_000_000,
};

/**
 * Fetch order: lower first. When a limit is reached, what gets left out is assets and data,
 * never the instructions, manifests or code ahead of them in the alphabet (`assets/` sorts before `SKILL.md`).
 */
export function fetchRank(rel: string, executable = false): number {
  if (rel === "SKILL.md" || /^(\.claude-plugin\/plugin\.json|hooks\/hooks\.json|\.mcp\.json|\.lsp\.json)$/.test(rel)) return 0;
  if (executable || isCodeFile(rel, "review") || isSkillMd(rel) || /^(commands|agents|hooks)\//.test(rel)) return 1;
  if (isDocFile(rel, { mdc: true, rst: true }) || /\.(json|jsonc|ya?ml|toml|ini|cfg|conf)$/i.test(rel)) return 2;
  return 3;
}

export interface LimitCandidate {
  rel: string;
  size: number;
  symlink?: boolean;
  executable?: boolean;
}

/** Picks what to fetch within LIMITS, most important files first. `wanted` keeps path order. */
export function selectWithinLimits<T extends LimitCandidate>(items: T[]): { wanted: T[]; skipped: { path: string; reason: string }[] } {
  const skipped: { path: string; reason: string }[] = [];
  const wanted: T[] = [];
  let total = 0;
  const ordered = [...items].sort((a, b) => fetchRank(a.rel, a.executable) - fetchRank(b.rel, b.executable) || a.rel.localeCompare(b.rel));
  for (const it of ordered) {
    if (it.symlink) skipped.push({ path: it.rel, reason: "symlink" });
    else if (wanted.length >= LIMITS.maxFiles) skipped.push({ path: it.rel, reason: "file count limit" });
    else if (it.size > LIMITS.maxFileBytes) skipped.push({ path: it.rel, reason: `file larger than ${LIMITS.maxFileBytes} bytes` });
    else if (total + it.size > LIMITS.maxTotalBytes) skipped.push({ path: it.rel, reason: "total size limit" });
    else {
      total += it.size;
      wanted.push(it);
    }
  }
  wanted.sort((a, b) => a.rel.localeCompare(b.rel));
  skipped.sort((a, b) => a.path.localeCompare(b.path));
  return { wanted, skipped };
}

/**
 * A skill or plugin is installed by copying exactly the vetted files, so anything left out
 * would be missing from the install. One medium finding per reason, not one per file.
 */
export function incompleteFindings(skipped: { path: string; reason: string }[]): Finding[] {
  const byReason = new Map<string, string[]>();
  for (const s of skipped) byReason.set(s.reason, [...(byReason.get(s.reason) ?? []), s.path]);
  return [...byReason].map(([reason, paths]) => ({
    rule: "not-scanned",
    severity: "medium" as const,
    file: sanitize(paths[0]!, 200),
    message: `Not fetched or scanned: ${paths.length} file(s) (${sanitize(reason, 80)}), e.g. ${paths.slice(0, 3).map((p) => sanitize(p, 120)).join(", ")}`,
  }));
}

/** The one reason an incomplete item gets; install refuses it whatever the flags. */
export function incompleteReason(skipped: { path: string; reason: string }[]): string | undefined {
  if (!skipped.length) return undefined;
  return `Incomplete: ${skipped.length} file(s) could not be fetched within skillscout's limits (${LIMITS.maxFiles} files, ${LIMITS.maxFileBytes / 1e6} MB a file, ${LIMITS.maxTotalBytes / 1e6} MB in all) or are symlinks, so they were not vetted. skillscout will not install a partial copy.`;
}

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

  const { wanted, skipped } = selectWithinLimits(
    scoped.map((e) => ({ e, rel: e.path.slice(prefix.length), size: e.size ?? 0, symlink: e.mode === "120000", executable: e.mode === "100755" })),
  );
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
