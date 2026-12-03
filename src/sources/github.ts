import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { getBytes, getJson, HttpError } from "./http.js";
import type { Provenance } from "../types.js";

const exec = promisify(execFile);
const API = "https://api.github.com";

let tokenPromise: Promise<string | undefined> | undefined;

/** GITHUB_TOKEN / GH_TOKEN, else `gh auth token`, else unauthenticated (60 req/h). */
export function githubToken(): Promise<string | undefined> {
  tokenPromise ??= (async () => {
    const env = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
    if (env) return env;
    try {
      const { stdout } = await exec("gh", ["auth", "token"], { timeout: 5000 });
      return stdout.trim() || undefined;
    } catch {
      return undefined;
    }
  })();
  return tokenPromise;
}

async function headers(): Promise<Record<string, string>> {
  const h: Record<string, string> = {
    accept: "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
  };
  const t = await githubToken();
  if (t) h.authorization = `Bearer ${t}`;
  return h;
}

export async function gh<T>(path: string): Promise<T> {
  try {
    return await getJson<T>(`${API}${path}`, { headers: await headers() });
  } catch (e) {
    if (e instanceof HttpError && (e.status === 403 || e.status === 429)) {
      throw new Error(
        `GitHub rate limit or permission error on ${path}. Set GITHUB_TOKEN or run \`gh auth login\` for higher limits.`,
      );
    }
    throw e;
  }
}

export async function resolveCommit(owner: string, repo: string, ref?: string): Promise<string> {
  if (ref && /^[0-9a-f]{40}$/.test(ref)) return ref; // already a commit: immutable, no lookup needed
  const c = await gh<{ sha: string }>(`/repos/${owner}/${repo}/commits/${encodeURIComponent(ref ?? "HEAD")}`);
  return c.sha;
}

export interface TreeEntry {
  path: string;
  mode: string;
  type: "blob" | "tree" | "commit";
  size?: number;
}

export async function getTree(owner: string, repo: string, sha: string): Promise<TreeEntry[]> {
  const t = await gh<{ tree: TreeEntry[]; truncated: boolean }>(
    `/repos/${owner}/${repo}/git/trees/${sha}?recursive=1`,
  );
  // GitHub cuts the listing off on very large repos. Vetting or installing from a
  // partial list would silently leave files out, so refuse rather than vouch for it.
  if (t.truncated) {
    throw new Error(
      `GitHub returned an incomplete file list for ${owner}/${repo}@${sha.slice(0, 12)} (the repository is too large to list in one request). ` +
        "skillscout cannot vouch for files it cannot see, so this repository cannot be vetted or installed.",
    );
  }
  return t.tree;
}

export async function getRawFile(owner: string, repo: string, sha: string, path: string, maxBytes: number): Promise<Buffer> {
  const url = `https://raw.githubusercontent.com/${owner}/${repo}/${sha}/${path.split("/").map(encodeURIComponent).join("/")}`;
  const t = await githubToken();
  return getBytes(url, t ? { headers: { authorization: `Bearer ${t}` } } : {}, maxBytes);
}

interface RepoMeta {
  stargazers_count: number;
  forks_count: number;
  created_at: string;
  pushed_at: string;
  archived: boolean;
  license: { spdx_id: string } | null;
  owner: { type: string };
}

export async function repoProvenance(owner: string, repo: string): Promise<Provenance> {
  try {
    const m = await gh<RepoMeta>(`/repos/${owner}/${repo}`);
    const notes: string[] = [];
    const ageDays = (Date.now() - Date.parse(m.created_at)) / 86_400_000;
    if (ageDays < 30) notes.push(`Repository is new (${Math.floor(ageDays)} days old).`);
    if (m.stargazers_count < 5) notes.push(`Repository has few stars (${m.stargazers_count}).`);
    if (m.archived) notes.push("Repository is archived.");
    if (!m.license) notes.push("No license declared.");
    return {
      stars: m.stargazers_count,
      forks: m.forks_count,
      createdAt: m.created_at,
      pushedAt: m.pushed_at,
      archived: m.archived,
      license: m.license?.spdx_id ?? null,
      ownerType: m.owner.type,
      notes,
    };
  } catch (e) {
    return { notes: [`Could not load repository metadata: ${(e as Error).message}`] };
  }
}

export interface CodeSearchHit {
  owner: string;
  repo: string;
  path: string; // path to SKILL.md
}

/** GitHub code search for SKILL.md files. Requires a token. */
export async function searchSkillFiles(query: string, perPage = 10): Promise<CodeSearchHit[]> {
  if (!(await githubToken())) return [];
  const q = encodeURIComponent(`${query} filename:SKILL.md`);
  const res = await gh<{ items: { path: string; repository: { full_name: string } }[] }>(
    `/search/code?q=${q}&per_page=${perPage}`,
  );
  return res.items.map((i) => {
    const [owner, repo] = i.repository.full_name.split("/") as [string, string];
    return { owner, repo, path: i.path };
  });
}

/** GitHub code search for Claude Code plugin manifests. Requires a token. Returns plugin root dirs. */
export async function searchPluginManifests(query: string, perPage = 10): Promise<CodeSearchHit[]> {
  if (!(await githubToken())) return [];
  const q = encodeURIComponent(`${query} filename:plugin.json path:.claude-plugin`);
  const res = await gh<{ items: { path: string; repository: { full_name: string } }[] }>(`/search/code?q=${q}&per_page=${perPage}`);
  return res.items
    .filter((i) => /(^|\/)\.claude-plugin\/plugin\.json$/.test(i.path))
    .map((i) => {
      const [owner, repo] = i.repository.full_name.split("/") as [string, string];
      return { owner, repo, path: i.path.replace(/\/?\.claude-plugin\/plugin\.json$/, "") };
    });
}
