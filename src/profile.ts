import { readdir, readFile, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import { parseFrontmatter } from "./fetchSkill.js";
import { sanitize } from "./sanitize.js";
import { parse as parseToml } from "smol-toml";
import { skillReadDirs, type Client } from "./paths.js";
import { mcpConfigFile } from "./mcpConfig.js";

/**
 * Builds a picture of what a project uses, entirely locally. Only the
 * resulting technology tags (e.g. "nextjs", "prisma") are ever sent to
 * search services; file contents, paths, and project names are not.
 */

export interface Signal {
  tag: string;
  evidence: string;
}

export interface InstalledItem {
  name: string;
  kind: "skill" | "mcp";
  scope: "project" | "user";
  description?: string;
  /** Length of name + description, which Claude Code keeps in context for every installed skill. */
  contextChars?: number;
}

export interface ContextCost {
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
export const SKILL_TOKEN_WARN = 3000;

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
  return { skills: skills.length, skillDescriptionChars: chars, approxTokens, mcpServers, ...(warning ? { warning } : {}) };
}

const JS_DEPS: Record<string, string> = {
  next: "nextjs", react: "react", vue: "vue", nuxt: "nuxt", svelte: "svelte", "@sveltejs/kit": "sveltekit",
  "@angular/core": "angular", astro: "astro", "solid-js": "solid", "@remix-run/react": "remix",
  express: "express", fastify: "fastify", hono: "hono", "@nestjs/core": "nestjs", koa: "koa",
  prisma: "prisma", "@prisma/client": "prisma", "drizzle-orm": "drizzle", mongoose: "mongodb", typeorm: "typeorm",
  pg: "postgres", "@neondatabase/serverless": "neon", "@supabase/supabase-js": "supabase", firebase: "firebase",
  convex: "convex", redis: "redis", ioredis: "redis", "@upstash/redis": "redis",
  stripe: "stripe", "@clerk/nextjs": "clerk", "next-auth": "auth", "better-auth": "auth", "@auth/core": "auth",
  tailwindcss: "tailwind", "@shadcn/ui": "shadcn", "framer-motion": "animation", motion: "animation",
  vitest: "vitest", jest: "jest", "@playwright/test": "playwright", playwright: "playwright", cypress: "cypress",
  "@testing-library/react": "testing-library", storybook: "storybook", "@storybook/react": "storybook",
  ai: "ai-sdk", "@anthropic-ai/sdk": "claude-api", openai: "openai", langchain: "langchain", "@langchain/core": "langchain",
  "@modelcontextprotocol/sdk": "mcp", three: "threejs", "react-native": "react-native", expo: "expo",
  electron: "electron", "@tauri-apps/api": "tauri", graphql: "graphql", "@trpc/server": "trpc", zod: "zod",
  vite: "vite", turbo: "turborepo", nx: "nx", "@biomejs/biome": "biome", eslint: "eslint",
  "@vercel/functions": "vercel", wrangler: "cloudflare-workers", "@cloudflare/workers-types": "cloudflare-workers",
  "@sentry/node": "sentry", "@sentry/nextjs": "sentry", posthog: "posthog", "posthog-js": "posthog", remotion: "remotion",
};

const PY_DEPS: Record<string, string> = {
  django: "django", fastapi: "fastapi", flask: "flask", torch: "pytorch", tensorflow: "tensorflow", jax: "jax",
  pandas: "pandas", polars: "polars", numpy: "numpy", "scikit-learn": "scikit-learn", langchain: "langchain",
  anthropic: "claude-api", openai: "openai", pytest: "pytest", sqlalchemy: "sqlalchemy", alembic: "alembic",
  streamlit: "streamlit", pydantic: "pydantic", celery: "celery", mcp: "mcp", playwright: "playwright",
  transformers: "huggingface", "llama-index": "llamaindex", dbt: "dbt", "dbt-core": "dbt", airflow: "airflow",
};

const FILE_SIGNALS: [RegExp, string][] = [
  [/^Cargo\.toml$/, "rust"], [/^go\.mod$/, "go"], [/^Gemfile$/, "ruby"], [/^(pom\.xml|build\.gradle(\.kts)?)$/, "java"],
  [/^composer\.json$/, "php"], [/\.csproj$/, "dotnet"], [/^pubspec\.yaml$/, "flutter"], [/^Package\.swift$/, "swift"],
  [/^Dockerfile$/, "docker"], [/^(docker-)?compose\.ya?ml$/, "docker-compose"], [/\.tf$/, "terraform"],
  [/^Chart\.yaml$/, "helm"], [/^vercel\.(json|ts)$/, "vercel"], [/^wrangler\.(toml|jsonc?)$/, "cloudflare-workers"],
  [/^netlify\.toml$/, "netlify"], [/^fly\.toml$/, "fly-io"], [/^schema\.prisma$/, "prisma"], [/^\.mcp\.json$/, "mcp"],
  [/^manage\.py$/, "django"], [/^artisan$/, "laravel"], [/^config\.ru$/, "rails"], [/^\.github$/, "github-actions"],
  [/^supabase$/, "supabase"], [/^k8s|kubernetes$/, "kubernetes"], [/^dbt_project\.yml$/, "dbt"], [/^Makefile$/, "make"],
];

const EXT_LANG: Record<string, string> = {
  ts: "TypeScript", tsx: "TypeScript", js: "JavaScript", jsx: "JavaScript", mjs: "JavaScript", py: "Python",
  rs: "Rust", go: "Go", rb: "Ruby", java: "Java", kt: "Kotlin", swift: "Swift", php: "PHP", cs: "C#",
  cpp: "C++", cc: "C++", c: "C", h: "C", dart: "Dart", scala: "Scala", ex: "Elixir", exs: "Elixir",
  lua: "Lua", sql: "SQL", vue: "Vue", svelte: "Svelte", tf: "Terraform", sh: "Shell", ipynb: "Jupyter",
};

const SKIP = new Set(["node_modules", ".git", "dist", "build", "out", ".next", ".nuxt", "target", "vendor", ".venv", "venv", "__pycache__", ".turbo", "coverage", ".cache"]);

export async function profileProject(dir: string, client: Client = "claude"): Promise<ProjectProfile> {
  const root = resolve(dir);
  const st = await stat(root).catch(() => undefined);
  if (!st?.isDirectory()) throw new Error(`Not a directory: ${root}`);

  const signals: Signal[] = [];
  const langCount = new Map<string, number>();
  const manifests: string[] = [];

  let seen = 0;
  async function walk(d: string, depth: number) {
    if (depth > 6 || seen > 8000) return;
    const entries = await readdir(d, { withFileTypes: true }).catch(() => []);
    for (const e of entries) {
      if (seen++ > 8000) return;
      const rel = join(d, e.name).slice(root.length + 1);
      if (e.isDirectory()) {
        if (SKIP.has(e.name) || (e.name.startsWith(".") && e.name !== ".github")) continue;
        for (const [re, tag] of FILE_SIGNALS) if (re.test(e.name)) signals.push({ tag, evidence: rel + "/" });
        await walk(join(d, e.name), depth + 1);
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
  await walk(root, 0);

  for (const m of manifests.slice(0, 30)) {
    const rel = m.slice(root.length + 1);
    const text = await readFile(m, "utf8").catch(() => "");
    if (m.endsWith("package.json")) {
      try {
        const pj = JSON.parse(text) as Record<string, Record<string, string> | undefined>;
        const deps = { ...pj.dependencies, ...pj.devDependencies, ...pj.peerDependencies };
        for (const name of Object.keys(deps)) {
          const tag = JS_DEPS[name] ?? (name.startsWith("@storybook/") ? "storybook" : name.startsWith("@radix-ui/") ? "radix-ui" : undefined);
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

  const tags = [...new Set(signals.map((s) => s.tag))];
  const languages = [...langCount.entries()].sort((a, b) => b[1] - a[1]).map(([name, files]) => ({ name, files }));
  const installed = await installedItems(root, client);

  return {
    root,
    languages: languages.slice(0, 10),
    tags,
    signals: dedupeSignals(signals).slice(0, 80),
    suggestedQueries: suggestQueries(tags, languages.map((l) => l.name)),
    installed,
    contextCost: contextCost(installed),
  };
}

function suggestQueries(tags: string[], languages: string[]): string[] {
  const q = new Set<string>();
  for (const t of tags) if (!["make", "zod", "vite", "eslint", "react"].includes(t)) q.add(t.replace(/-/g, " "));
  // A few generic, high-value areas keyed off the main language.
  const main = languages[0]?.toLowerCase();
  if (main) q.add(`${main} testing`);
  if (tags.includes("react") && !tags.includes("nextjs")) q.add("react");
  return [...q].slice(0, 15);
}

function dedupeSignals(s: Signal[]): Signal[] {
  const seen = new Set<string>();
  return s.filter((x) => {
    const k = x.tag + "|" + x.evidence;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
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
