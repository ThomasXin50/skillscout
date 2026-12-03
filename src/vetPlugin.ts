import { mkdir, writeFile, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { hashFiles, LIMITS, mapLimit } from "./fetchSkill.js";
import { parseSkillRef } from "./ref.js";
import { sanitize } from "./sanitize.js";
import { llmReview } from "./scan/llm.js";
import { capFinding, scanFiles } from "./scan/rules.js";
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
const AUTO_EVENTS = /^(SessionStart|SessionEnd|UserPromptSubmit|PreToolUse|PostToolUse|Stop|SubagentStop|PreCompact|Notification)$/;
const PKG_RUNNERS = /^(npx|bunx|pnpx|uvx|pipx)$/;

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
    return JSON.parse(f.content.toString("utf8")) as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

interface HookCmd {
  event: string;
  matcher?: string;
  command: string;
  file: string;
}

export function extractHooks(doc: unknown, file: string): HookCmd[] {
  const root = (doc as { hooks?: unknown })?.hooks ?? doc;
  if (!root || typeof root !== "object") return [];
  const out: HookCmd[] = [];
  for (const [event, groups] of Object.entries(root as Record<string, unknown>)) {
    if (!Array.isArray(groups)) continue;
    for (const g of groups as { matcher?: string; hooks?: { type?: string; command?: string }[] }[]) {
      for (const h of g?.hooks ?? []) {
        if (h?.command) out.push({ event, matcher: g.matcher, command: String(h.command), file });
      }
    }
  }
  return out;
}

export function analyzePlugin(files: SkillFile[]): { findings: Finding[]; reviewReasons: string[]; name?: string; description?: string; hooks: HookCmd[]; mcpServers: string[] } {
  const findings: Finding[] = [];
  const reviewReasons: string[] = [];
  const manifest = json(files, ".claude-plugin/plugin.json");
  if (!manifest) findings.push({ rule: "no-manifest", severity: "low", file: ".claude-plugin/plugin.json", message: "No plugin manifest; components are inferred from directories" });

  // Hooks: default file plus any declared in the manifest.
  const hookSources: [unknown, string][] = [];
  const hf = json(files, "hooks/hooks.json");
  if (hf) hookSources.push([hf, "hooks/hooks.json"]);
  if (manifest?.hooks && typeof manifest.hooks === "object") hookSources.push([manifest.hooks, ".claude-plugin/plugin.json"]);
  if (typeof manifest?.hooks === "string") {
    const p = String(manifest.hooks).replace(/^\.\//, "");
    const d = json(files, p);
    if (d) hookSources.push([d, p]);
  }
  const hooks = hookSources.flatMap(([d, f]) => extractHooks(d, f));
  for (const h of hooks) {
    const auto = AUTO_EVENTS.test(h.event);
    const remoteCode = /\b(npx|bunx|pnpx|uvx|pipx)\b[^;&|]*(git\+|https?:\/\/)|\b(curl|wget)\b[^;&]*\|\s*(ba|z)?sh\b/i.test(h.command);
    const net = remoteCode || /\b(curl|wget|ncat|ssh|scp)\b|\bnc\s|https?:\/\//i.test(h.command);
    findings.push({
      rule: remoteCode ? "hook-remote-code" : net ? "hook-network" : "plugin-hook",
      severity: net ? "high" : "medium",
      file: h.file,
      message: `Runs a shell command automatically on ${h.event}${h.matcher ? ` (matcher: ${sanitize(h.matcher, 40)})` : ""}${auto ? "" : " (unrecognized event)"}${remoteCode ? ", downloading and running code that is not pinned" : net ? " and it uses the network" : ""}`,
      excerpt: sanitize(h.command, 120),
    });
  }
  if (hooks.length) reviewReasons.push(`Plugin defines ${hooks.length} hook command(s) that run automatically without asking.`);

  // MCP servers bundled with the plugin.
  const mcpDoc = (json(files, ".mcp.json") ?? (typeof manifest?.mcpServers === "object" ? { mcpServers: manifest.mcpServers } : undefined)) as { mcpServers?: Record<string, { command?: string; args?: string[]; url?: string }> } | undefined;
  const servers = Object.entries(mcpDoc?.mcpServers ?? (mcpDoc as Record<string, { command?: string; args?: string[]; url?: string }> | undefined) ?? {});
  for (const [name, cfg] of servers) {
    if (!cfg || typeof cfg !== "object") continue;
    if (cfg.command && PKG_RUNNERS.test(cfg.command)) {
      const pkgArg = (cfg.args ?? []).find((a) => !String(a).startsWith("-"));
      if (pkgArg && !/@\d|==\d|@sha|:\d/.test(String(pkgArg).replace(/^@[^/]+\//, ""))) {
        findings.push({ rule: "unpinned-mcp-package", severity: "medium", file: ".mcp.json", message: `MCP server "${sanitize(name, 40)}" runs an unpinned package; it can change after vetting`, excerpt: sanitize(pkgArg, 80) });
      }
    }
    if (cfg.url) reviewReasons.push(`Bundles remote MCP server "${sanitize(name, 40)}" (${sanitize(cfg.url, 80)}), not vetted here; vet it with vet_mcp_server if it is in the registry.`);
  }

  if (manifest?.dependencies) reviewReasons.push("Plugin declares dependencies on other plugins, which are installed automatically and are not vetted here.");

  return {
    findings,
    reviewReasons,
    name: typeof manifest?.name === "string" ? manifest.name : undefined,
    description: typeof manifest?.description === "string" ? manifest.description : undefined,
    hooks,
    mcpServers: servers.map(([n]) => n),
  };
}

/** Parts of a plugin Claude Code loads or runs; findings elsewhere are capped. */
const PLUGIN_LOADED = /^(commands|agents|skills|hooks|scripts|bin|\.claude-plugin|output-styles)\/|^\.mcp\.json$/;

export function adjustForPlugin(f: Finding): Finding {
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
  const staticFindings = [...a.findings, ...scanFiles(fetched.files).map(adjustForPlugin)];
  for (const s of fetched.skipped) staticFindings.push({ rule: "not-scanned", severity: "medium", file: s.path, message: `Not scanned: ${s.reason}` });

  const name = sanitize(a.name ?? (ref.path?.split("/").pop() || ref.repo), 80);
  const description = sanitize(a.description ?? "", 1200);
  const codeFiles = fetched.files.filter((f) => f.executable || CODE_EXT.test(f.path));
  const [llm, provenance] = await Promise.all([
    llmReview({ kind: "plugin", name, description, files: fetched.files }),
    repoProvenance(ref.owner, ref.repo),
  ]);
  if (a.mcpServers.length) provenance.notes.push(`Bundles MCP server(s): ${a.mcpServers.map((n) => sanitize(n, 40)).join(", ")}.`);

  const { verdict, risk, reasons } = decide({
    staticFindings,
    llm,
    partnerAudits: [],
    hasCode: codeFiles.length > 0 || a.hooks.length > 0 || a.mcpServers.length > 0,
    codeNote: `${codeFiles.length} code file(s), ${a.hooks.length} hook(s), ${a.mcpServers.length} MCP server(s)`,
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

