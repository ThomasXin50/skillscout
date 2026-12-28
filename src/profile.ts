import { readdir, readFile, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { parseFrontmatter } from "./fetchSkill.js";
import { sanitize } from "./sanitize.js";
import { parse as parseToml } from "smol-toml";
import { skillReadDirs, userClaudeDir, type Client } from "./paths.js";
import { mcpConfigFile } from "./mcpConfig.js";

/**
 * Builds a picture of what a project uses, entirely locally. Only the
 * resulting technology tags (e.g. "nextjs", "prisma") and the name of the main
 * language are ever sent to search services; file contents, paths, and project names are not.
 */

export interface Signal {
  tag: string;
  /** The first place the tag was seen. */
  evidence: string;
}

export interface InstalledItem {
  name: string;
  kind: "skill" | "mcp";
  scope: "project" | "user";
  description?: string;
  /** Length of name + description, which Claude Code keeps in context for every installed skill. */
  contextChars?: number;
  /** Set for a skill that comes inside an installed Claude Code plugin: the plugin's name. */
  plugin?: string;
}

export interface ContextCost {
  /** What the numbers cover: standalone skills, plus the skills of enabled Claude Code plugins. */
  covers: "standalone and plugin skills";
  /** How many of `skills` come inside plugins. */
  pluginSkills: number;
  skills: number;
  skillDescriptionChars: number;
  approxTokens: number;
  mcpServers: number;
  warning?: string;
}

export interface ProjectProfile {
  root: string;
  languages: { name: string; files: number }[];
  tags: string[];
  signals: Signal[];
  suggestedQueries: string[];
  installed: InstalledItem[];
  contextCost: ContextCost;
}

/** Rough budget above which installed skill descriptions start to crowd the context. */
const SKILL_TOKEN_WARN = 3000;

export function contextCost(installed: InstalledItem[]): ContextCost {
  const skills = installed.filter((i) => i.kind === "skill");
  const chars = skills.reduce((n, s) => n + (s.contextChars ?? 0), 0);
  const approxTokens = Math.round(chars / 4);
  const mcpServers = installed.filter((i) => i.kind === "mcp").length;
  const warning =
    approxTokens > SKILL_TOKEN_WARN
      ? `Installed skill descriptions use ~${approxTokens} tokens of every session's context. Consider removing unused skills.`
      : mcpServers > 8
        ? `${mcpServers} project MCP servers; each adds its tool definitions to context.`
        : undefined;
  return { covers: "standalone and plugin skills", pluginSkills: skills.filter((s) => s.plugin).length, skills: skills.length, skillDescriptionChars: chars, approxTokens, mcpServers, ...(warning ? { warning } : {}) };
}

const JS_DEPS: Record<string, string> = {
  next: "nextjs", react: "react", vue: "vue", nuxt: "nuxt", svelte: "svelte", "@sveltejs/kit": "sveltekit",
  "@angular/core": "angular", astro: "astro", "solid-js": "solid", "@remix-run/react": "remix",
  express: "express", fastify: "fastify", hono: "hono", "@nestjs/core": "nestjs", koa: "koa",
  prisma: "prisma", "@prisma/client": "prisma", "drizzle-orm": "drizzle", mongoose: "mongodb", typeorm: "typeorm",
  pg: "postgres", "@neondatabase/serverless": "neon", "@supabase/supabase-js": "supabase", firebase: "firebase",
  convex: "convex", redis: "redis", ioredis: "redis", "@upstash/redis": "redis",
  stripe: "stripe", "@clerk/nextjs": "clerk", auth0: "auth0", "@auth0/nextjs-auth0": "auth0", "aws-cdk-lib": "aws", "aws-sdk": "aws",
  "@shopify/shopify-api": "shopify", "@shopify/shopify-app-remix": "shopify", "next-auth": "auth", "better-auth": "auth", "@auth/core": "auth",
  tailwindcss: "tailwind", "@shadcn/ui": "shadcn", "framer-motion": "animation", motion: "animation",
  vitest: "vitest", jest: "jest", "@playwright/test": "playwright", playwright: "playwright", cypress: "cypress",
  "@testing-library/react": "testing-library", storybook: "storybook", "@storybook/react": "storybook",
  ai: "ai-sdk", "@anthropic-ai/sdk": "claude-api", openai: "openai", langchain: "langchain", "@langchain/core": "langchain",
  "@modelcontextprotocol/sdk": "mcp", three: "threejs", "react-native": "react-native", expo: "expo",
  electron: "electron", "@tauri-apps/api": "tauri", graphql: "graphql", "@trpc/server": "trpc",
  turbo: "turborepo", nx: "nx", "@biomejs/biome": "biome",
  "@vercel/functions": "vercel", wrangler: "cloudflare-workers", "@cloudflare/workers-types": "cloudflare-workers",
  "@sentry/node": "sentry", "@sentry/nextjs": "sentry", posthog: "posthog", "posthog-js": "posthog", remotion: "remotion",
};

const PREFIX_DEPS: [string, string][] = [["@storybook/", "storybook"], ["@radix-ui/", "radix-ui"], ["@aws-sdk/", "aws"], ["@shopify/", "shopify"]];

const PY_DEPS: Record<string, string> = {
  django: "django", fastapi: "fastapi", flask: "flask", torch: "pytorch", tensorflow: "tensorflow", jax: "jax",
  pandas: "pandas", polars: "polars", numpy: "numpy", "scikit-learn": "scikit-learn", langchain: "langchain",
  anthropic: "claude-api", openai: "openai", pytest: "pytest", sqlalchemy: "sqlalchemy", alembic: "alembic",
  streamlit: "streamlit", pydantic: "pydantic", celery: "celery", mcp: "mcp", playwright: "playwright",
  transformers: "huggingface", "llama-index": "llamaindex", dbt: "dbt", "dbt-core": "dbt", airflow: "airflow",
  boto3: "aws", "auth0-python": "auth0", redis: "redis", "sentry-sdk": "sentry", stripe: "stripe", supabase: "supabase",
  asyncpg: "postgres", psycopg: "postgres", psycopg2: "postgres", "psycopg2-binary": "postgres", pymongo: "mongodb", motor: "mongodb",
};

const FILE_SIGNALS: [RegExp, string][] = [
  [/^Cargo\.toml$/, "rust"], [/^go\.mod$/, "go"], [/^Gemfile$/, "ruby"], [/^(pom\.xml|build\.gradle(\.kts)?)$/, "java"],
  [/^composer\.json$/, "php"], [/\.csproj$/, "dotnet"], [/^pubspec\.yaml$/, "flutter"], [/^Package\.swift$/, "swift"],
  [/^Dockerfile$/, "docker"], [/^(docker-)?compose\.ya?ml$/, "docker-compose"], [/\.tf$/, "terraform"],
  [/^Chart\.yaml$/, "helm"], [/^vercel\.(json|ts)$/, "vercel"], [/^wrangler\.(toml|jsonc?)$/, "cloudflare-workers"],
  [/^netlify\.toml$/, "netlify"], [/^fly\.toml$/, "fly-io"], [/^schema\.prisma$/, "prisma"], [/^\.mcp\.json$/, "mcp"],
  [/^manage\.py$/, "django"], [/^artisan$/, "laravel"], [/^config\.ru$/, "rails"], [/^\.github$/, "github-actions"],
  [/^supabase$/, "supabase"], [/^(k8s|kubernetes)$/, "kubernetes"], [/^dbt_project\.yml$/, "dbt"],
  [/^project\.godot$/, "godot"], [/^ProjectVersion\.txt$/, "unity"], [/^AndroidManifest\.xml$/, "android"],
  [/^Podfile$|\.xcodeproj$/, "ios"], [/^mix\.exs$/, "elixir"], [/^(cdk\.json|serverless\.ya?ml)$/, "aws"],
  [/^wp-config\.php$/, "wordpress"], [/^shopify\.app\.toml$/, "shopify"],
  // Rojo projects are "<name>.project.json" (Nx's plain project.json is something else); Wally is the Roblox package manager.
  [/^wally\.toml$|\.rbxlx?$|\.project\.json$/, "roblox"], [/\.project\.json$/, "rojo"],
];

/** Every tag the profiler can emit (kept in step with relevance.ts by a test). */
export const PROFILER_TAGS: ReadonlySet<string> = new Set([
  ...Object.values(JS_DEPS), ...Object.values(PY_DEPS), ...FILE_SIGNALS.map(([, tag]) => tag), "storybook", "radix-ui", "aws", "shopify",
]);

/** Deployment and tooling tags: searched after what the code itself depends on. */
const INFRA = new Set(["docker", "docker-compose", "github-actions", "kubernetes", "helm", "terraform", "vercel", "netlify", "fly-io"]);
/** Tags that already say what kind of project this is, so the bare language adds nothing as a query. */
const FRAMEWORKS = new Set([
  "nextjs", "react", "vue", "nuxt", "svelte", "sveltekit", "angular", "astro", "solid", "remix", "express", "fastify", "hono", "nestjs", "koa",
  "react-native", "expo", "electron", "tauri", "django", "fastapi", "flask", "streamlit", "pytorch", "tensorflow", "rails", "laravel", "flutter",
  "unity", "godot", "roblox", "android", "ios", "wordpress", "shopify",
]);

const EXT_LANG: Record<string, string> = {
  ts: "TypeScript", tsx: "TypeScript", js: "JavaScript", jsx: "JavaScript", mjs: "JavaScript", py: "Python",
  rs: "Rust", go: "Go", rb: "Ruby", java: "Java", kt: "Kotlin", swift: "Swift", php: "PHP", cs: "C#",
  cpp: "C++", cc: "C++", c: "C", h: "C", dart: "Dart", scala: "Scala", ex: "Elixir", exs: "Elixir",
  lua: "Lua", luau: "Luau", sql: "SQL", vue: "Vue", svelte: "Svelte", tf: "Terraform", sh: "Shell", ipynb: "Jupyter",
};

const SKIP = new Set(["node_modules", ".git", "dist", "build", "out", ".next", ".nuxt", "target", "vendor", ".venv", "venv", "__pycache__", ".turbo", "coverage", ".cache"]);

export async function profileProject(dir: string, client: Client = "claude"): Promise<ProjectProfile> {
  const root = resolve(dir);
  const st = await stat(root).catch(() => undefined);
  if (!st?.isDirectory()) throw new Error(`Not a directory: ${root}`);

  const signals: Signal[] = [];
  const langCount = new Map<string, number>();
  const manifests: string[] = [];

  // Breadth-first, files before subdirectories, so root and shallow manifests are always
  // seen before the entry budget runs out in a large monorepo.
  let seen = 0;
  let level = [root];
  for (let depth = 0; depth <= 6 && level.length && seen <= 8000; depth++) {
    const next: string[] = [];
    for (const d of level) {
      if (seen > 8000) break;
      const entries = await readdir(d, { withFileTypes: true }).catch(() => []);
      for (const e of entries) {
        if (seen++ > 8000) break;
        const rel = join(d, e.name).slice(root.length + 1);
        if (e.isDirectory()) {
          if (SKIP.has(e.name) || (e.name.startsWith(".") && e.name !== ".github")) continue;
          for (const [re, tag] of FILE_SIGNALS) if (re.test(e.name)) signals.push({ tag, evidence: rel + "/" });
          next.push(join(d, e.name));
          continue;
        }
        if (!e.isFile()) continue;
        for (const [re, tag] of FILE_SIGNALS) if (re.test(e.name)) signals.push({ tag, evidence: rel });
        if (/^(package\.json|pyproject\.toml|requirements[\w-]*\.txt|Pipfile)$/.test(e.name)) manifests.push(join(d, e.name));
        const ext = e.name.split(".").pop()?.toLowerCase() ?? "";
        const lang = EXT_LANG[ext];
        if (lang) langCount.set(lang, (langCount.get(lang) ?? 0) + 1);
      }
    }
    level = next;
  }

  for (const m of manifests.slice(0, 30)) {
    const rel = m.slice(root.length + 1);
    const text = await readFile(m, "utf8").catch(() => "");
    if (m.endsWith("package.json")) {
      try {
        const pj = JSON.parse(text) as Record<string, Record<string, string> | undefined>;
        const deps = { ...pj.dependencies, ...pj.devDependencies, ...pj.peerDependencies };
        for (const name of Object.keys(deps)) {
          const tag = JS_DEPS[name] ?? PREFIX_DEPS.find(([prefix]) => name.startsWith(prefix))?.[1];
          if (tag) signals.push({ tag, evidence: `${rel}: ${name}` });
        }
      } catch {
        /* ignore malformed */
      }
    } else {
      for (const [name, tag] of Object.entries(PY_DEPS)) {
        const re = new RegExp(`(^|["'\\s,\\[])${name.replace(/[-.]/g, "[-_.]")}\\s*([<>=~!\\[;"',]|$)`, "im");
        if (re.test(text)) signals.push({ tag, evidence: `${rel}: ${name}` });
      }
    }
  }

  // Strongest evidence first, and what the code depends on before how it is deployed.
  const count = new Map<string, number>();
  for (const s of signals) count.set(s.tag, (count.get(s.tag) ?? 0) + 1);
  const tags = [...count.keys()].sort((a, b) => Number(INFRA.has(a)) - Number(INFRA.has(b)) || count.get(b)! - count.get(a)!);
  const languages = [...langCount.entries()].sort((a, b) => b[1] - a[1]).map(([name, files]) => ({ name, files }));
  const installed = await installedItems(root, client);

  return {
    root,
    languages: languages.slice(0, 10),
    tags,
    signals: tags.map((tag) => signals.find((s) => s.tag === tag)!).slice(0, 80),
    suggestedQueries: suggestQueries(tags, languages[0]?.name),
    installed,
    contextCost: contextCost(installed),
  };
}

function suggestQueries(tags: string[], mainLanguage?: string): string[] {
  const q = new Set<string>();
  for (const t of tags) if (t !== "react" || !tags.includes("nextjs")) q.add(t.replace(/-/g, " "));
  const out = [...q].slice(0, 13);
  const main = mainLanguage?.toLowerCase();
  if (main) {
    if (!tags.some((t) => FRAMEWORKS.has(t)) && !out.includes(main)) out.push(main);
    out.push(`${main} testing`);
  }
  return out;
}

async function installedItems(root: string, client: Client): Promise<InstalledItem[]> {
  const out: InstalledItem[] = [];
  for (const scope of ["project", "user"] as const) {
   for (const dir of new Set(skillReadDirs(scope, root, client))) {
    const entries = await readdir(dir, { withFileTypes: true }).catch(() => []);
    for (const e of entries) {
      if (!e.isDirectory() && !e.isSymbolicLink()) continue;
      const md = await readFile(join(dir, e.name, "SKILL.md"), "utf8").catch(() => undefined);
      if (!md) continue;
      const fm = parseFrontmatter(md);
      out.push({
        name: sanitize(fm.name ?? e.name, 80),
        kind: "skill",
        scope,
        description: sanitize(fm.description, 160),
        contextChars: String(fm.name ?? e.name).length + String(fm.description ?? "").length,
      });
    }
   }
  }
  if (client === "claude") out.push(...(await pluginSkills(root)));
  try {
    const text = await readFile(mcpConfigFile("project", root, client), "utf8");
    const servers = client === "codex"
      ? ((parseToml(text) as { mcp_servers?: Record<string, unknown> }).mcp_servers ?? {})
      : ((JSON.parse(text) as { mcpServers?: Record<string, unknown> }).mcpServers ?? {});
    for (const name of Object.keys(servers)) out.push({ name: sanitize(name, 80), kind: "mcp", scope: "project" });
  } catch {
    /* no project MCP config */
  }
  return out;
}


/**
 * Skills inside the Claude Code plugins that load in this project: user-scope plugins, and
 * project- or local-scope ones installed for this directory. Disabled plugins are left out.
 * Only names and descriptions are read (frontmatter), as for standalone skills.
 */
async function pluginSkills(root: string): Promise<InstalledItem[]> {
  const base = userClaudeDir();
  const reg = await readFile(join(base, "plugins", "installed_plugins.json"), "utf8").then((t) => JSON.parse(t) as { plugins?: unknown })
    .catch(() => undefined);
  if (!reg?.plugins || typeof reg.plugins !== "object") return [];
  const enabled: Record<string, unknown> = await readFile(join(base, "settings.json"), "utf8")
    .then((t) => (JSON.parse(t) as { enabledPlugins?: Record<string, unknown> }).enabledPlugins ?? {})
    .catch(() => ({}));
  const out: InstalledItem[] = [];
  for (const [key, installs] of Object.entries(reg.plugins as Record<string, unknown>)) {
    if (enabled[key] === false || !Array.isArray(installs)) continue;
    const inst = installs.find(
      (i): i is { installPath: string; scope?: string; projectPath?: string } =>
        !!i && typeof i.installPath === "string" && (i.scope === undefined || i.scope === "user" || (typeof i.projectPath === "string" && resolve(i.projectPath) === resolve(root))),
    );
    if (!inst) continue;
    const plugin = sanitize(key.split("@")[0], 80);
    const dir = join(inst.installPath, "skills");
    for (const e of await readdir(dir, { withFileTypes: true }).catch(() => [])) {
      if (!e.isDirectory()) continue;
      const md = await readFile(join(dir, e.name, "SKILL.md"), "utf8").catch(() => undefined);
      if (!md) continue;
      const fm = parseFrontmatter(md);
      out.push({
        name: sanitize(fm.name ?? e.name, 80),
        kind: "skill",
        scope: inst.scope === undefined || inst.scope === "user" ? "user" : "project",
        description: sanitize(fm.description, 160),
        contextChars: String(fm.name ?? e.name).length + String(fm.description ?? "").length,
        plugin,
      });
    }
  }
  return out;
}
