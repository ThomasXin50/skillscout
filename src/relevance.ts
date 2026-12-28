import { parseFrontmatter } from "./fetchSkill.js";
import { isSkillMd } from "./fileKind.js";
import { sanitize } from "./sanitize.js";
import { getRawFile, getTree, githubToken } from "./sources/github.js";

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

/**
 * Technologies we can recognize in a description; mentioning one the project lacks is a mismatch.
 * Strings match case-insensitively on word boundaries. Names that are also plain English
 * ("express", "swift", "unity") are regexes on the original text, so they only count
 * capitalized ("Swift", not "a swift response") or qualified ("Go modules").
 */
export const TECH: Record<string, (string | RegExp)[]> = {
  nextjs: ["next.js", "nextjs", "next js", "app router"], react: ["react"], vue: ["vue"], nuxt: ["nuxt"], svelte: ["svelte"], sveltekit: ["sveltekit"],
  angular: ["angular"], astro: ["astro"], remix: [/\bRemix\b/], solid: ["solidjs", "solid-js"], express: ["express.js", "expressjs", /\bExpress\b/],
  fastify: ["fastify"], hono: ["hono"], nestjs: ["nestjs"], prisma: ["prisma"], drizzle: ["drizzle"], mongodb: ["mongodb", "mongoose"],
  postgres: ["postgres", "postgresql"], supabase: ["supabase"], firebase: ["firebase"], convex: ["convex"], neon: [/\bNeon\b/],
  redis: ["redis", "upstash"], stripe: ["stripe"], clerk: ["clerk"], auth0: ["auth0"], tailwind: ["tailwind"], playwright: ["playwright"],
  cypress: ["cypress"], jest: ["jest"], vitest: ["vitest"], "react-native": ["react native", "react-native"], expo: [/\bExpo\b/],
  electron: ["electron"], tauri: ["tauri"], flutter: ["flutter"], "cloudflare-workers": ["cloudflare", "wrangler"], vercel: ["vercel"],
  netlify: ["netlify"], "fly-io": ["fly.io"], aws: ["aws"], django: ["django"], fastapi: ["fastapi"], flask: ["flask"], rails: ["rails"],
  laravel: ["laravel"], pytorch: ["pytorch"], tensorflow: ["tensorflow"], terraform: ["terraform"], docker: ["docker"],
  kubernetes: ["kubernetes", "k8s", /\bHelm\b/], shopify: ["shopify"], wordpress: ["wordpress"], unity: ["unity3d", /\bUnity\b/], godot: ["godot"],
  roblox: ["roblox"], rojo: ["rojo"], luau: ["luau"], sentry: [/\bSentry\b/],
  android: ["android"], ios: ["ios", "xcode"],
  // Languages.
  typescript: ["typescript"], javascript: ["javascript"], python: ["python"], rust: ["rust", /\bCargo\b/], kotlin: ["kotlin"],
  go: ["golang", "goroutine", "goroutines", /\bGo (language|code|modules?|projects?|services?|apps?|applications?|backends?|programs?|packages?|tests?|testing|development|developers?|idioms|concurrency|patterns)\b/i, /\b(in|for|with|and|using|idiomatic) Go\b/],
  swift: ["swiftui", /\bSwift\b/], dotnet: [".net", "c#", "dotnet"], java: ["java"], ruby: ["ruby"], php: ["php"], elixir: ["elixir"],
};
const IMPLIES: Record<string, string[]> = {
  nextjs: ["react"], remix: ["react"], "react-native": ["react"], expo: ["react", "react-native"], nuxt: ["vue"], sveltekit: ["svelte"],
  neon: ["postgres"], supabase: ["postgres"], "docker-compose": ["docker"], helm: ["kubernetes"], ios: ["swift"], unity: ["dotnet"], roblox: ["luau"], rojo: ["roblox", "luau"],
  typescript: ["javascript"], javascript: ["typescript"], rails: ["ruby"], laravel: ["php"], django: ["python"], fastapi: ["python"], flask: ["python"],
};
export const LANG_TAGS: Record<string, string> = {
  TypeScript: "typescript", JavaScript: "javascript", Python: "python", Rust: "rust", Go: "go", Swift: "swift", Kotlin: "kotlin",
  Java: "java", Ruby: "ruby", PHP: "php", "C#": "dotnet", Elixir: "elixir", Luau: "luau",
};

const GENERIC = new Set(["skill", "skills", "patterns", "pattern", "best", "practices", "practice", "setup", "guide", "helper", "expert", "pro", "the", "and", "for", "with", "agent", "claude", "code", "dev", "development", "tool", "tools", "mcp", "server"]);

export function projectTechSet(ctx: ProjectContext, languages: string[] = []): Set<string> {
  const s = new Set(ctx.tags);
  for (const l of languages) if (LANG_TAGS[l]) s.add(LANG_TAGS[l]);
  for (const t of [...s]) for (const i of IMPLIES[t] ?? []) s.add(i);
  return s;
}

export function mentionedTech(text: string): Set<string> {
  const t = ` ${text.toLowerCase().replace(/[^a-z0-9.#+\s-]/g, " ")} `;
  const out = new Set<string>();
  for (const [tag, words] of Object.entries(TECH)) {
    if (words.some((w) => (typeof w === "string" ? new RegExp(`(^|[\\s-])${w.replace(/[.+#]/g, "\\$&")}($|[\\s-])`).test(t) : w.test(text)))) out.add(tag);
  }
  return out;
}

/** Loose stem match, so "testing" matches "test-driven" and "tests". `text` must be lowercase. */
export function mentions(text: string, word: string): boolean {
  const stem = word.length > 5 ? word.slice(0, Math.max(4, word.length - 3)) : word;
  return new RegExp(`(^|[^a-z0-9])${stem.replace(/[.+#]/g, "\\$&")}`).test(text);
}

export interface Relevance {
  score: number;
  why: string[];
}

export function relevance(name: string, description: string | undefined, project: Set<string>, intent: string[] = []): Relevance {
  // Names are lowercase-with-dashes; title-case them so "swift-concurrency" counts as Swift.
  const text = `${name.replace(/[-_/]+/g, " ").replace(/\b[a-z]/g, (c) => c.toUpperCase())}. ${description ?? ""}`;
  const techs = mentionedTech(text);
  const matched = [...techs].filter((t) => project.has(t));
  const foreign = [...techs].filter((t) => !project.has(t));
  const why: string[] = [];
  let score = 0;
  if (matched.length) {
    score += 2 * matched.length;
    why.push(`uses ${matched.join(", ")}`);
  }
  // Something built for technology the project does not use is probably noise. One flat
  // penalty however many it names, and none for a broad list that includes the project's stack.
  if (foreign.length && !(matched.length && techs.size >= 3)) {
    score -= matched.length ? 1 : 3;
    why.push(`also targets ${foreign.join(", ")} (not detected in project)`);
  }
  const lower = text.toLowerCase().replace(/[-_/]/g, " ");
  const intentHits = intent.filter((q) => {
    const words = q.toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length > 1 && !GENERIC.has(w));
    return words.length > 0 && words.filter((w) => mentions(lower, w)).length > words.length / 2;
  });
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

const treeCache = new Map<string, Promise<string[]>>();

/**
 * Fetch a skills.sh candidate's frontmatter description from the default branch.
 * Descriptions only feed ranking, so nothing is pinned here and no GitHub API quota
 * is spent: common paths are guessed on raw.githubusercontent.com, and only with a
 * GitHub token is there a fallback of one tree lookup per repo.
 */
export async function skillDescription(owner: string, repo: string, skill: string): Promise<string | undefined> {
  const key = `${owner}/${repo}`;
  try {
    const guesses = [`skills/${skill}/SKILL.md`, `${skill}/SKILL.md`, `.claude/skills/${skill}/SKILL.md`, `plugins/${skill}/SKILL.md`];
    if (repo === skill) guesses.push("SKILL.md");
    for (const g of guesses) {
      const d = await tryDescription(owner, repo, g);
      if (d !== undefined) return d;
    }
    if (!(await githubToken())) return undefined;
    if (!treeCache.has(key)) {
      const paths = getTree(owner, repo, "HEAD").then((t) => t.filter((e) => e.type === "blob" && isSkillMd(e.path)).map((e) => e.path));
      treeCache.set(key, paths);
      paths.catch(() => treeCache.delete(key)); // a failure (rate limit, network) must not stick
    }
    const paths = await treeCache.get(key)!;
    const hit = paths.find((p) => p.split("/").slice(-2, -1)[0]?.toLowerCase() === skill.toLowerCase());
    return hit ? tryDescription(owner, repo, hit) : undefined;
  } catch {
    return undefined;
  }
}

async function tryDescription(owner: string, repo: string, path: string): Promise<string | undefined> {
  try {
    const buf = await getRawFile(owner, repo, "HEAD", path, 200_000);
    const fm = parseFrontmatter(buf.toString("utf8"));
    return fm.description ? sanitize(fm.description, 400) : "";
  } catch {
    return undefined;
  }
}

/** A plugin candidate's manifest description (sanitized), read from the default branch. */
export async function pluginDescription(owner: string, repo: string, path: string): Promise<string | undefined> {
  try {
    const file = `${path ? path.replace(/\/+$/, "") + "/" : ""}.claude-plugin/plugin.json`;
    const manifest = JSON.parse((await getRawFile(owner, repo, "HEAD", file, 100_000)).toString("utf8")) as { description?: unknown };
    return typeof manifest.description === "string" ? sanitize(manifest.description, 400) : "";
  } catch {
    return undefined;
  }
}
