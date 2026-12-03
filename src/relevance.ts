import { parseFrontmatter } from "./fetchSkill.js";
import { sanitize } from "./sanitize.js";
import { getRawFile, getTree, githubToken, resolveCommit } from "./sources/github.js";

/**
 * Project-aware relevance for search candidates:
 *  - fetch each top skill's real description (frontmatter only),
 *  - score overlap with what the project actually uses,
 *  - penalize candidates built for technology the project does not use,
 *  - fold near-duplicates into one result with alternatives.
 */

export interface ProjectContext {
  tags: string[];
  /** Free-text intent from the user, e.g. "add e2e tests". */
  intent?: string[];
}

/** Technologies we can recognize in a description; mentioning one the project lacks is a mismatch. */
const TECH: Record<string, string[]> = {
  nextjs: ["next.js", "nextjs", "next js", "app router"], react: ["react"], vue: ["vue"], nuxt: ["nuxt"], svelte: ["svelte"], sveltekit: ["sveltekit"],
  angular: ["angular"], astro: ["astro"], remix: ["remix"], solid: ["solidjs", "solid-js"], express: ["express"], fastify: ["fastify"], hono: ["hono"],
  nestjs: ["nestjs"], prisma: ["prisma"], drizzle: ["drizzle"], mongodb: ["mongodb", "mongoose"], postgres: ["postgres", "postgresql"],
  supabase: ["supabase"], firebase: ["firebase"], convex: ["convex"], neon: ["neon"], redis: ["redis", "upstash"], stripe: ["stripe"],
  clerk: ["clerk"], auth0: ["auth0"], tailwind: ["tailwind"], playwright: ["playwright"], cypress: ["cypress"], jest: ["jest"], vitest: ["vitest"],
  "react-native": ["react native", "react-native"], expo: ["expo"], electron: ["electron"], tauri: ["tauri"], flutter: ["flutter"],
  "cloudflare-workers": ["cloudflare", "workers", "wrangler"], vercel: ["vercel"], netlify: ["netlify"], "fly-io": ["fly.io"], aws: ["aws", "lambda"],
  django: ["django"], fastapi: ["fastapi"], flask: ["flask"], rails: ["rails"], laravel: ["laravel"], pytorch: ["pytorch"], tensorflow: ["tensorflow"],
  rust: ["rust", "cargo"], go: ["golang"], swift: ["swift", "swiftui"], kotlin: ["kotlin"], dotnet: [".net", "c#", "dotnet"], terraform: ["terraform"],
  kubernetes: ["kubernetes", "k8s", "helm"], docker: ["docker"], shopify: ["shopify"], wordpress: ["wordpress"], unity: ["unity"], godot: ["godot"],
};
const IMPLIES: Record<string, string[]> = {
  nextjs: ["react"], remix: ["react"], "react-native": ["react"], expo: ["react", "react-native"], nuxt: ["vue"], sveltekit: ["svelte"],
  neon: ["postgres"], supabase: ["postgres"], "cloudflare-workers": [], django: [], rails: [],
};
const LANG_TAGS: Record<string, string> = { TypeScript: "typescript", JavaScript: "javascript", Python: "python", Rust: "rust", Go: "go", Swift: "swift", Kotlin: "kotlin" };

const GENERIC = new Set(["skill", "skills", "patterns", "pattern", "best", "practices", "practice", "setup", "guide", "helper", "expert", "pro", "the", "and", "for", "with", "agent", "claude", "code", "dev", "development", "tool", "tools", "mcp", "server"]);

export function projectTechSet(ctx: ProjectContext, languages: string[] = []): Set<string> {
  const s = new Set(ctx.tags);
  for (const t of ctx.tags) for (const i of IMPLIES[t] ?? []) s.add(i);
  for (const l of languages) if (LANG_TAGS[l]) s.add(LANG_TAGS[l]);
  return s;
}

export function mentionedTech(text: string): Set<string> {
  const t = ` ${text.toLowerCase().replace(/[^a-z0-9.#+\s-]/g, " ")} `;
  const out = new Set<string>();
  for (const [tag, words] of Object.entries(TECH)) {
    if (words.some((w) => new RegExp(`(^|[\\s-])${w.replace(/[.+#]/g, "\\$&")}($|[\\s-])`).test(t))) out.add(tag);
  }
  return out;
}

export interface Relevance {
  score: number;
  why: string[];
}

export function relevance(name: string, description: string | undefined, project: Set<string>, intent: string[] = []): Relevance {
  const text = `${name.replace(/[-_/]/g, " ")} ${description ?? ""}`;
  const techs = mentionedTech(text);
  const matched = [...techs].filter((t) => project.has(t));
  const foreign = [...techs].filter((t) => !project.has(t));
  const why: string[] = [];
  let score = 0;
  if (matched.length) {
    score += 2 * matched.length;
    why.push(`uses ${matched.join(", ")}`);
  }
  // A skill about something the project does not use is probably noise, unless it also matches.
  if (foreign.length) {
    score -= matched.length ? 1 * foreign.length : 3 * foreign.length;
    why.push(`also targets ${foreign.join(", ")} (not detected in project)`);
  }
  const lower = text.toLowerCase();
  const intentHits = intent.filter((q) => q.toLowerCase().split(/\s+/).filter((w) => w.length > 2 && !GENERIC.has(w)).every((w) => lower.includes(w)));
  if (intentHits.length) {
    score += 3 * intentHits.length;
    why.push(`matches "${intentHits.join('", "')}"`);
  }
  if (description === undefined) why.push("description unavailable");
  return { score, why };
}

/** Key used to fold near-duplicates: significant name tokens, sorted. */
export function topicKey(name: string): string {
  const toks = name
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length > 1 && !GENERIC.has(t));
  return [...new Set(toks)].sort().join(" ");
}

// ---- description fetching -------------------------------------------------

const shaCache = new Map<string, Promise<string>>();
const treeCache = new Map<string, Promise<string[]>>();

/**
 * Fetch a skills.sh candidate's frontmatter description. Guesses common paths on
 * raw.githubusercontent.com first (not API rate-limited), then, with a GitHub
 * token, falls back to one tree lookup per repo.
 */
export async function skillDescription(owner: string, repo: string, skill: string): Promise<string | undefined> {
  const key = `${owner}/${repo}`;
  try {
    if (!shaCache.has(key)) shaCache.set(key, resolveCommit(owner, repo));
    const sha = await shaCache.get(key)!;
    const guesses = [`skills/${skill}/SKILL.md`, `${skill}/SKILL.md`, `.claude/skills/${skill}/SKILL.md`, `plugins/${skill}/SKILL.md`];
    if (repo === skill) guesses.push("SKILL.md");
    for (const g of guesses) {
      const d = await tryDescription(owner, repo, sha, g);
      if (d !== undefined) return d;
    }
    if (!(await githubToken())) return undefined;
    if (!treeCache.has(key)) {
      treeCache.set(key, getTree(owner, repo, sha).then((t) => t.filter((e) => e.type === "blob" && /(^|\/)SKILL\.md$/.test(e.path)).map((e) => e.path)));
    }
    const paths = await treeCache.get(key)!;
    const hit = paths.find((p) => p.split("/").slice(-2, -1)[0]?.toLowerCase() === skill.toLowerCase());
    return hit ? tryDescription(owner, repo, sha, hit) : undefined;
  } catch {
    return undefined;
  }
}

async function tryDescription(owner: string, repo: string, sha: string, path: string): Promise<string | undefined> {
  try {
    const buf = await getRawFile(owner, repo, sha, path, 200_000);
    const fm = parseFrontmatter(buf.toString("utf8"));
    return fm.description ? sanitize(fm.description, 400) : "";
  } catch {
    return undefined;
  }
}

const pluginShaCache = new Map<string, Promise<string>>();

/** A plugin candidate's manifest description (sanitized), read from the default branch. */
export async function pluginDescription(owner: string, repo: string, path: string): Promise<string | undefined> {
  const key = `${owner}/${repo}`;
  try {
    if (!pluginShaCache.has(key)) pluginShaCache.set(key, shaCache.get(key) ?? resolveCommit(owner, repo));
    const sha = await pluginShaCache.get(key)!;
    const file = `${path ? path.replace(/\/+$/, "") + "/" : ""}.claude-plugin/plugin.json`;
    const manifest = JSON.parse((await getRawFile(owner, repo, sha, file, 100_000)).toString("utf8")) as { description?: unknown };
    return typeof manifest.description === "string" ? sanitize(manifest.description, 400) : "";
  } catch {
    return undefined;
  }
}
