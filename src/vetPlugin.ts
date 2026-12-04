import { mkdir, writeFile, rm } from "node:fs/promises";
import { dirname, join, posix } from "node:path";
import { hashFiles, LIMITS, mapLimit, parseFrontmatter } from "./fetchSkill.js";
import { parseSkillRef } from "./ref.js";
import { sanitize } from "./sanitize.js";
import { llmReview } from "./scan/llm.js";
import { capFinding, frontmatterFindings, scanFiles } from "./scan/rules.js";
import { getRawFile, getTree, repoProvenance, resolveCommit } from "./sources/github.js";
import { decide } from "./verdict.js";
import { loadReusableVet, saveVet } from "./vetCache.js";
import type { Finding, SkillFile, SkillRef, VetResult } from "./types.js";

/**
 * Claude Code plugins bundle commands, agents, skills, hooks and MCP servers.
 * Hooks run shell commands automatically on agent events, so every hook is
 * surfaced as a finding and any plugin with hooks needs a human look.
 */

const CODE_EXT = /\.(sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|php|ps1|bat|cmd)$/i;

/** Tools that download a package and run it, and those that do so through a subcommand. */
const PKG_RUNNERS = new Set(["npx", "bunx", "pnpx", "uvx"]);
const PKG_SUBCOMMANDS: Record<string, string> = { pnpm: "dlx", yarn: "dlx", bun: "x", npm: "exec", pipx: "run" };

/**
 * The package a server command downloads and runs without a pinned version, if any.
 * The runner is found wherever it sits in the command line and however it is spelled
 * (/usr/bin/npx, npx.cmd, `cmd /c npx`, `sh -c "npx ..."`, `pnpm dlx`).
 * Not handled: a flag that takes a separate value before the package (`uvx --python 3.12 pkg`
 * reports "3.12"), and runners started some other way (a script, `uv tool run`).
 */
export function unpinnedPackage(command: unknown, args: unknown[] = []): string | undefined {
  const words = [command, ...args]
    .filter((x): x is string => typeof x === "string")
    .flatMap((s) => s.split(/\s+/))
    .map((w) => w.replace(/^["']+|["']+$/g, ""))
    .filter(Boolean);
  for (let i = 0; i < words.length; i++) {
    const tool = words[i]!.replace(/^.*[\\/]/, "").replace(/\.(cmd|exe|bat|ps1)$/i, "").toLowerCase();
    let rest = words.slice(i + 1);
    const sub = Object.hasOwn(PKG_SUBCOMMANDS, tool) ? PKG_SUBCOMMANDS[tool] : undefined;
    if (sub) {
      if (rest.find((w) => !w.startsWith("-")) !== sub) continue;
      rest = rest.slice(rest.indexOf(sub) + 1);
    } else if (!PKG_RUNNERS.has(tool)) continue;
    const pkg = rest.find((w) => !w.startsWith("-"));
    return pkg && !/@\d|==\d|@sha|:\d/.test(pkg.replace(/^@[^/]+\//, "")) ? pkg : undefined;
  }
  return undefined;
}

export function parsePluginRef(input: string): SkillRef {
  const body = input.trim();
  const m = body.match(/^([^/:@\s]+)\/([^/:@\s]+)(@[^\s]+)?$/);
  if (m) return parseSkillRef(`${m[1]}/${m[2]}:${m[3] ?? ""}`);
  return parseSkillRef(body);
}

export interface FetchedPlugin {
  sha: string;
  path: string;
  files: SkillFile[];
  skipped: { path: string; reason: string }[];
  contentHash: string;
}

export async function fetchPlugin(ref: SkillRef): Promise<FetchedPlugin> {
  const sha = await resolveCommit(ref.owner, ref.repo, ref.ref);
  const tree = await getTree(ref.owner, ref.repo, sha);
  const path = ref.path ?? "";
  const prefix = path ? path + "/" : "";
  const inDir = tree.filter((e) => e.type === "blob" && e.path.startsWith(prefix) && !/(^|\/)(\.git|node_modules)\//.test(e.path));
  const rel = (p: string) => p.slice(prefix.length);
  const looksLikePlugin = inDir.some((e) => /^(\.claude-plugin\/plugin\.json|hooks\/hooks\.json|\.mcp\.json|(commands|agents|skills)\/)/.test(rel(e.path)));
  if (!looksLikePlugin) throw new Error(`No Claude Code plugin found at ${ref.owner}/${ref.repo}:${path || "(root)"}`);

  const skipped: { path: string; reason: string }[] = [];
  const wanted: typeof inDir = [];
  let total = 0;
  for (const e of inDir.sort((a, b) => a.path.localeCompare(b.path))) {
    const r = rel(e.path);
    if (wanted.length >= LIMITS.maxFiles) skipped.push({ path: r, reason: "file count limit" });
    else if ((e.size ?? 0) > LIMITS.maxFileBytes) skipped.push({ path: r, reason: "file too large" });
    else if (total + (e.size ?? 0) > LIMITS.maxTotalBytes) skipped.push({ path: r, reason: "total size limit" });
    else if (e.mode === "120000") skipped.push({ path: r, reason: "symlink" });
    else {
      total += e.size ?? 0;
      wanted.push(e);
    }
  }
  const files = await mapLimit(wanted, 8, async (e) => {
    const content = await getRawFile(ref.owner, ref.repo, sha, e.path, LIMITS.maxFileBytes);
    return { path: rel(e.path), size: content.length, executable: e.mode === "100755", content };
  });
  return { sha, path, files, skipped, contentHash: hashFiles(files) };
}

function json(files: SkillFile[], path: string): Record<string, unknown> | undefined {
  const f = files.find((x) => x.path === path);
  if (!f) return undefined;
  try {
    return JSON.parse(f.content.toString("utf8").replace(/^﻿/, "")) as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

interface Hook {
  event: string;
  matcher?: string;
  /** command | http | prompt | agent, or "" when the entry is not one of those or lacks its field. */
  type: string;
  /** What runs: the shell command, the URL, or the prompt (the raw entry when type is ""). */
  command: string;
  file: string;
}

export function extractHooks(doc: unknown, file: string): Hook[] {
  const root = (doc as { hooks?: unknown })?.hooks ?? doc;
  if (!root || typeof root !== "object") return [];
  const out: Hook[] = [];
  for (const [event, groups] of Object.entries(root as Record<string, unknown>)) {
    if (!Array.isArray(groups)) continue;
    for (const g of groups as { matcher?: string; hooks?: unknown }[]) {
      if (!g || typeof g !== "object") continue;
      for (const h of (Array.isArray(g.hooks) ? g.hooks : [g]) as Record<string, unknown>[]) {
        if (!h || typeof h !== "object") continue;
        const type = typeof h.type === "string" ? h.type : h.command ? "command" : "";
        const what = { command: h.command, http: h.url, prompt: h.prompt, agent: h.prompt }[type];
        out.push(typeof what === "string" ? { event, matcher: g.matcher, type, command: what, file } : { event, matcher: g.matcher, type: "", command: JSON.stringify(h), file });
      }
    }
  }
  return out;
}

const MANIFEST = ".claude-plugin/plugin.json";
/** Manifest fields that hold paths to things Claude Code loads or runs. */
const PATH_KEYS = ["commands", "agents", "skills", "hooks", "mcpServers", "lspServers", "outputStyles", "themes", "monitors"];

/** The path strings in a manifest field (a path or a list), relative to the plugin root. */
function paths(v: unknown): string[] {
  return [v].flat().filter((x): x is string => typeof x === "string").map((s) => posix.normalize(s).replace(/^\.\/?$|\/$/g, ""));
}

const under = (file: string, dir: string) => !dir || file === dir || file.startsWith(dir + "/");

export function analyzePlugin(files: SkillFile[]): { findings: Finding[]; reviewReasons: string[]; name?: string; description?: string; hooks: Hook[]; mcpServers: string[]; loaded: string[] } {
  const findings: Finding[] = [];
  const reviewReasons: string[] = [];
  const manifest = json(files, MANIFEST);
  if (!manifest) findings.push({ rule: "no-manifest", severity: "low", file: MANIFEST, message: "No plugin manifest; components are inferred from directories" });
  // Never capped as docs: whatever the manifest points at, plus (below) files that auto-run commands mention.
  const loaded = PATH_KEYS.flatMap((k) => paths(manifest?.[k]));

  /** A component's config: its default file, plus the manifest field as inline config, a path, or a list of either. */
  const configs = (key: string, def: string): [Record<string, unknown>, string][] => {
    const out: [Record<string, unknown>, string][] = [];
    for (const p of new Set([def, ...paths(manifest?.[key])])) {
      const doc = json(files, p);
      if (doc && typeof doc === "object") out.push([doc, p]);
      else if (p !== def || files.some((f) => f.path === p)) findings.push({ rule: "plugin-config-unreadable", severity: "medium", file: sanitize(p, 120), message: `Plugin ${key} file is missing or not valid JSON, so what it runs could not be listed` });
    }
    for (const v of [manifest?.[key]].flat()) if (v && typeof v === "object") out.push([v as Record<string, unknown>, MANIFEST]);
    return out;
  };

  // Hooks: the default file, any declared in the manifest, and frontmatter of commands, agents and skills.
  const hookSources: [unknown, string][] = configs("hooks", "hooks/hooks.json");
  for (const f of files) {
    if (!/\.md$/i.test(f.path) || !(/^(commands|agents|skills)\//.test(f.path) || loaded.some((p) => under(f.path, p)))) continue;
    const text = f.content.toString("utf8");
    const fmHooks = parseFrontmatter(text).hooks;
    if (fmHooks) hookSources.push([{ hooks: fmHooks }, f.path]);
    // scanFiles already does this for SKILL.md; the name/description rule only applies there.
    if (!/(^|\/)SKILL\.md$/.test(f.path)) findings.push(...frontmatterFindings(f.path, text).filter((x) => x.rule !== "frontmatter"));
  }
  const hooks = hookSources.flatMap(([d, f]) => extractHooks(d, f));
  for (const h of hooks) {
    const on = `automatically on ${sanitize(h.event, 40)}${h.matcher ? ` (matcher: ${sanitize(h.matcher, 40)})` : ""}`;
    const remoteCode = /\b(npx|bunx|pnpx|uvx|pipx)\b[^;&|]*(git\+|https?:\/\/)|\b(curl|wget)\b[^;&]*\|\s*(ba|z)?sh\b/i.test(h.command);
    const net = remoteCode || /\b(curl|wget|ncat|ssh|scp)\b|\bnc\s|https?:\/\//i.test(h.command);
    const [rule, severity, message]: [string, Finding["severity"], string] =
      h.type === "command"
        ? [remoteCode ? "hook-remote-code" : net ? "hook-network" : "plugin-hook", net ? "high" : "medium", `Runs a shell command ${on}${remoteCode ? ", downloading and running code that is not pinned" : net ? " and it uses the network" : ""}`]
        : h.type === "http"
          ? ["hook-http", "high", `Sends the event's data (such as prompts and tool inputs) to a URL ${on}`]
          : h.type === "prompt" || h.type === "agent"
            ? ["hook-prompt", "medium", `Runs ${h.type === "agent" ? "an agent" : "a model prompt"} ${on}`]
            : ["hook-unrecognized", "medium", `Unrecognized hook type, runs ${on}; it could not be analyzed`];
    findings.push({ rule, severity, file: h.file, message, excerpt: sanitize(h.command, 120) });
  }
  if (hooks.length) reviewReasons.push(`Plugin defines ${hooks.length} hook(s) that run automatically without asking.`);

  // MCP and language servers bundled with the plugin: both are commands Claude Code starts on its own.
  const names: string[] = [];
  const serverText: string[] = [];
  for (const [kind, key, def] of [["MCP", "mcpServers", ".mcp.json"], ["LSP", "lspServers", ".lsp.json"]] as const) {
    for (const [doc, file] of configs(key, def)) {
      for (const [name, cfg] of Object.entries((doc[key] ?? doc) as Record<string, { command?: unknown; args?: unknown; url?: unknown }>)) {
        if (!cfg || typeof cfg !== "object") continue;
        const label = `${kind} server "${sanitize(name, 40)}"`;
        const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
        names.push(kind === "MCP" ? name : `${name} (LSP)`);
        // A working directory acts like a `cd`: the command can then name files in it without their path.
        const cwd = (cfg as { cwd?: unknown }).cwd;
        serverText.push(JSON.stringify(cfg) + (typeof cwd === "string" ? `\ncd "${cwd}"` : ""));
        if (kind === "LSP") findings.push({ rule: "plugin-lsp-server", severity: "low", file, message: `Starts ${label} automatically when a matching file is opened`, excerpt: sanitize([cfg.command, ...args].join(" "), 120) });
        const pkgArg = unpinnedPackage(cfg.command, args);
        if (pkgArg) {
          findings.push({ rule: `unpinned-${kind.toLowerCase()}-package`, severity: "medium", file, message: `${label} runs an unpinned package; it can change after vetting`, excerpt: sanitize(pkgArg, 80) });
        }
        if (cfg.url) reviewReasons.push(`Bundles remote ${label} (${sanitize(cfg.url, 80)}), not vetted here; vet it with vet_mcp_server if it is in the registry.`);
      }
    }
  }

  if (manifest?.dependencies) reviewReasons.push("Plugin declares dependencies on other plugins, which are installed automatically and are not vetted here.");

  // Files that hooks and servers mention, and files those mention in turn, are run rather than read as docs.
  // A file counts as mentioned by its path from the plugin root, or by its path from a directory the text
  // `cd`s into (`cd "${CLAUDE_PLUGIN_ROOT}/docs" && sh run.sh`) or, for a file's own text, from its own directory.
  // Still missed: directories or names worked out at run time (variables, $(...), globs, string building).
  const texts = [...hooks.map((h) => h.command), ...serverText].map((text) => ({ text, dirs: cdDirs(text) }));
  const rest = new Set(files);
  for (let i = 0; i < texts.length; i++) {
    const { text, dirs } = texts[i]!;
    for (const f of rest) {
      if (!text.includes(f.path) && !dirs.some((d) => under(f.path, d) && mentions(text, d ? f.path.slice(d.length + 1) : f.path))) continue;
      rest.delete(f);
      loaded.push(f.path);
      const own = f.content.toString("utf8");
      texts.push({ text: own, dirs: [posix.dirname(f.path).replace(/^\.$/, ""), ...cdDirs(own)] });
    }
  }

  return {
    findings,
    reviewReasons,
    name: typeof manifest?.name === "string" ? manifest.name : undefined,
    description: typeof manifest?.description === "string" ? manifest.description : undefined,
    hooks,
    mcpServers: names,
    loaded,
  };
}

/** Directories inside the plugin that a command line changes into, relative to the plugin root ("" is the root). */
function cdDirs(text: string): string[] {
  return [...text.matchAll(/\b(?:cd|pushd)\s+(?:--\s+)?("[^"\n]*"|'[^'\n]*'|[^\s;&|)]+)/g)]
    .map((m) => m[1]!.replace(/^["']|["']$/g, "").replace(/^\$\{?CLAUDE_PLUGIN_ROOT\}?\/?/, ""))
    .filter((d) => !/^\/|\$|`|^~/.test(d))
    .map((d) => posix.normalize(d || ".").replace(/^\.\/?$|\/$/g, ""))
    .filter((d) => !d.startsWith(".."));
}

/** Whether `text` names `rel` as a whole path: `sh run.sh`, `./run.sh`, "run.sh", but not `rerun.sh`. */
function mentions(text: string, rel: string): boolean {
  if (!text.includes(rel)) return false;
  return new RegExp(`(^|[\\s"'=(/])${rel.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}($|[\\s"';&|)])`).test(text);
}

/** Parts of a plugin Claude Code loads or runs; findings elsewhere are capped. */
const PLUGIN_LOADED = /^(commands|agents|skills|hooks|scripts|bin|\.claude-plugin|output-styles)\/|^\.mcp\.json$/;

/** `loaded` is analyzePlugin's list of paths the manifest, hooks or servers point at; those are never capped. */
export function adjustForPlugin(f: Finding, loaded: string[] = []): Finding {
  if (loaded.some((p) => under(f.file, p))) return f;
  if (/^(tests?|__tests__|spec|docs?|examples?|\.github)\//.test(f.file)) return capFinding(f, "tests or docs");
  if (/\.(md|mdx|markdown|txt)$/i.test(f.file) && !PLUGIN_LOADED.test(f.file)) return capFinding(f, "documentation");
  return f;
}

export async function vetPlugin(ref: SkillRef, opts: { refresh?: boolean } = {}): Promise<VetResult> {
  const id = `${ref.owner}/${ref.repo}:${ref.path ?? ""}`;
  const sha = await resolveCommit(ref.owner, ref.repo, ref.ref);
  if (!opts.refresh) {
    const cached = await loadReusableVet("plugin", id, sha);
    if (cached) return cached;
  }
  const fetched = await fetchPlugin({ ...ref, ref: sha });
  const a = analyzePlugin(fetched.files);
  const staticFindings = [...a.findings, ...scanFiles(fetched.files).map((f) => adjustForPlugin(f, a.loaded))];
  for (const s of fetched.skipped) staticFindings.push({ rule: "not-scanned", severity: "medium", file: s.path, message: `Not scanned: ${s.reason}` });

  const name = sanitize(a.name ?? (ref.path?.split("/").pop() || ref.repo), 80);
  const description = sanitize(a.description ?? "", 1200);
  const codeFiles = fetched.files.filter((f) => f.executable || CODE_EXT.test(f.path));
  const [llm, provenance] = await Promise.all([
    llmReview({ kind: "plugin", name, description, files: fetched.files }),
    repoProvenance(ref.owner, ref.repo),
  ]);
  if (a.mcpServers.length) provenance.notes.push(`Bundles MCP or LSP server(s): ${a.mcpServers.map((n) => sanitize(n, 40)).join(", ")}.`);

  const { verdict, risk, reasons } = decide({
    staticFindings,
    llm,
    partnerAudits: [],
    hasCode: codeFiles.length > 0 || a.hooks.length > 0 || a.mcpServers.length > 0,
    codeNote: `${codeFiles.length} code file(s), ${a.hooks.length} hook(s), ${a.mcpServers.length} MCP or LSP server(s)`,
    codeFiles: codeFiles.map((f) => f.path),
    reviewReasons: a.reviewReasons,
  });

  const result: VetResult = {
    kind: "plugin",
    id,
    source: `${ref.owner}/${ref.repo}`,
    path: fetched.path,
    sha: fetched.sha,
    contentHash: fetched.contentHash,
    name,
    description,
    verdict,
    risk,
    reasons,
    staticFindings: [...staticFindings, ...(llm.findings ?? [])],
    llm: { ...llm, findings: undefined },
    partnerAudits: [],
    provenance,
    files: fetched.files.map((f) => ({ path: f.path, size: f.size, executable: f.executable })),
    skipped: fetched.skipped,
    vettedAt: new Date().toISOString(),
  };
  await saveVet(result);
  return result;
}

/** Write a vetted plugin's exact files into a directory (used by install). */
export async function writePluginFiles(files: SkillFile[], dest: string): Promise<void> {
  await rm(dest, { recursive: true, force: true });
  for (const f of files) {
    const target = join(dest, f.path);
    if (!target.startsWith(dest + "/")) throw new Error(`Path escapes plugin directory: ${f.path}`);
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, f.content, { mode: f.executable ? 0o755 : 0o644 });
  }
}

