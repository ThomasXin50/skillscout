import { sanitize } from "./sanitize.js";
import { githubToken, searchPluginManifests, searchSkillFiles } from "./sources/github.js";
import { searchMcpRegistry } from "./sources/mcpRegistry.js";
import { npmWeeklyDownloads } from "./sources/packages.js";
import { partnerRiskSummary, searchSkillsSh } from "./sources/skillssh.js";
import type { Kind } from "./types.js";
import { mapLimit } from "./fetchSkill.js";
import { mentions, pluginDescription, projectTechSet, relevance, skillDescription, topicKey, type ProjectContext } from "./relevance.js";

export interface Candidate {
  kind: Kind;
  /** Pass this to vet_skill / vet_mcp_server. */
  ref: string;
  name: string;
  description?: string;
  /** Which catalogs returned it; only reported when more than one did. */
  origin?: string[];
  matchedQueries: string[];
  installs?: number;
  partnerRisk?: Record<string, string>;
  distribution?: string[]; // mcp: npm, pypi, oci, remote
  weeklyDownloads?: number;
  /** mcp: year the registry entry was last updated. */
  updated?: number;
  /** Why it ranks where it does (relevance to the project). */
  why?: string[];
  /** Near-duplicate candidates folded into this one. */
  alternatives?: string[];
  score: number;
}

/** A candidate while it is being ranked; the extra fields never leave search(). */
interface Found extends Candidate {
  origin: string[];
  /** mcp: npm package name, used for popularity. */
  npmPackage?: string;
  /** mcp: registry entry not updated in over a year. */
  stale?: boolean;
}

export interface SearchOptions {
  queries: string[];
  kinds?: Kind[];
  limit?: number;
  includeGithub?: boolean;
  /** What is already installed, to leave out of the results. */
  exclude?: { name: string; kind: string }[];
  /** When given, candidates are re-ranked by fit with the project. */
  project?: ProjectContext & { languages?: string[] };
}

// Names and refs come from third parties and end up in the agent's context and in
// follow-up tool calls, so anything outside a plain identifier charset is dropped.
const REF = /^[A-Za-z0-9@][A-Za-z0-9@._:/+#-]{0,199}$/;
const NAME = /^[A-Za-z0-9@][A-Za-z0-9 @._:/+#-]{0,99}$/;
const NPM_NAME = /^(@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/;

// GitHub code search allows about 10 requests a minute.
const CODE_SEARCH_QUERIES = 6;
const CODE_SEARCH_REQUESTS = 8;

export async function search(opts: SearchOptions): Promise<{ candidates: Candidate[]; errors: string[] }> {
  const errors: string[] = [];
  const kinds = new Set<Kind>(opts.kinds ?? ["skill", "mcp", "plugin"]);
  if (kinds.has("plugin") && !(await githubToken())) {
    kinds.delete("plugin");
    if (opts.kinds?.includes("plugin")) errors.push("Plugin search needs a GitHub token (GITHUB_TOKEN or `gh auth login`).");
  }
  const queries = [...new Set(opts.queries.map((q) => q.trim()).filter(Boolean))].slice(0, 20);
  const byRef = new Map<string, Found>();

  const add = (c: Pick<Found, "kind" | "ref" | "name" | "description" | "installs" | "distribution" | "npmPackage">, origin: string, q: string, updatedAt?: string) => {
    if (!REF.test(c.ref) || c.ref.includes("..") || !NAME.test(c.name)) return;
    const key = `${c.kind}:${c.ref.toLowerCase()}`;
    const existing = byRef.get(key);
    if (existing) {
      if (!existing.matchedQueries.includes(q)) existing.matchedQueries.push(q);
      if (!existing.origin.includes(origin)) existing.origin.push(origin);
      existing.installs = Math.max(existing.installs ?? 0, c.installs ?? 0) || existing.installs;
      return;
    }
    const updated = updatedAt ? Date.parse(updatedAt) : NaN;
    byRef.set(key, {
      kind: c.kind,
      ref: c.ref,
      name: c.name,
      ...(c.description ? { description: sanitize(c.description, 200) } : {}),
      ...(c.installs ? { installs: c.installs } : {}),
      ...(c.distribution ? { distribution: c.distribution.filter((d) => /^[a-z0-9-]{1,20}$/.test(d)) } : {}),
      ...(c.npmPackage && c.npmPackage.length <= 214 && NPM_NAME.test(c.npmPackage) ? { npmPackage: c.npmPackage } : {}),
      ...(Number.isFinite(updated) ? { updated: new Date(updated).getUTCFullYear(), stale: Date.now() - updated > 365 * 86_400_000 } : {}),
      origin: [origin],
      matchedQueries: [q],
      score: 0,
    });
  };

  // One error line per source, however many of its queries failed.
  const tally = new Map<string, { total: number; failed: number; reason?: string }>();
  const track = (source: string, p: Promise<void>): Promise<void> => {
    const t = tally.get(source) ?? { total: 0, failed: 0 };
    tally.set(source, t);
    t.total++;
    return p.catch((e) => {
      const m = (e as Error).message ?? String(e);
      t.failed++;
      t.reason ??= /HTTP \d+/.exec(m)?.[0] ?? (/rate limit/i.test(m) ? "rate limit or permission error" : sanitize(m, 80));
    });
  };

  const skillsSh = (q: string) =>
    searchSkillsSh(q).then((hits) => hits.slice(0, 12).forEach((h) => add({ kind: "skill", ref: h.id, name: h.name, installs: h.installs }, "skills.sh", q)));
  // Every registry entry is an MCP server, so a query made only of words like "mcp" or "server"
  // matches the whole registry and returns arbitrary (alphabetical) entries.
  const registry = (q: string) =>
    searchMcpRegistry(q, 15).then((servers) =>
      servers.forEach((s) =>
        add(
          {
            kind: "mcp",
            ref: s.name,
            name: s.name,
            description: s.description,
            distribution: [...new Set([...(s.packages ?? []).map((p) => String(p.registryType)), ...((s.remotes?.length ?? 0) ? ["remote"] : [])])],
            npmPackage: s.packages?.find((p) => p.registryType === "npm")?.identifier,
          },
          "mcp-registry",
          q,
          s.updatedAt,
        ),
      ),
    );
  const githubSkills = (q: string) =>
    searchSkillFiles(q, 8).then((hits) =>
      hits.forEach((h) => {
        const dir = h.path.replace(/\/?SKILL\.md$/, "");
        add({ kind: "skill", ref: `${h.owner}/${h.repo}:${dir}`, name: dir.split("/").pop() || h.repo }, "github", q);
      }),
    );
  const githubPlugins = (q: string) =>
    searchPluginManifests(q, 10).then((hits) =>
      hits.forEach((h) => add({ kind: "plugin", ref: h.path ? `${h.owner}/${h.repo}:${h.path}` : `${h.owner}/${h.repo}`, name: h.path.split("/").pop() || h.repo }, "github", q)),
    );

  // Code search is one rate-limited request per query: only the first few queries
  // (what the user asked for first), two at a time.
  const intent = new Set(opts.project?.intent?.map((q) => q.trim()));
  const codeJobs: (() => Promise<void>)[] = [];
  for (const q of [...queries.filter((q) => intent.has(q)), ...queries.filter((q) => !intent.has(q))].slice(0, CODE_SEARCH_QUERIES)) {
    if (kinds.has("plugin") && !isGenericQuery(q)) codeJobs.push(() => track("github plugins", githubPlugins(q)));
    if (kinds.has("skill") && opts.includeGithub) codeJobs.push(() => track("github", githubSkills(q)));
  }
  await Promise.all([
    ...queries.flatMap((q) => [
      ...(kinds.has("skill") ? [track("skills.sh", skillsSh(q))] : []),
      ...(kinds.has("mcp") && !isGenericQuery(q) ? [track("mcp-registry", registry(q))] : []),
    ]),
    mapLimit(codeJobs.slice(0, CODE_SEARCH_REQUESTS), 2, (job) => job()),
  ]);
  for (const [source, t] of tally) if (t.failed) errors.push(`${source}: ${t.failed}/${t.total} queries failed (${t.reason})`);

  // Installed MCP servers are named by their config key ("github"), not their registry
  // name ("io.github.github/github-mcp-server"), so those are compared by topic.
  const installed = new Set((opts.exclude ?? []).map((i) => i.name.toLowerCase()));
  const installedMcp = new Set((opts.exclude ?? []).filter((i) => i.kind === "mcp").map((i) => topicKey(i.name)).filter(Boolean));
  const installedSkills = (opts.exclude ?? []).filter((i) => i.kind === "skill").map((i) => nameTokens(i.name));
  let candidates = [...byRef.values()].filter(
    (c) =>
      !installed.has(c.name.toLowerCase()) &&
      !installed.has(c.ref.toLowerCase()) &&
      !(c.kind === "mcp" && installedMcp.has(topicKey(c.name.split("/").pop()!))) &&
      !(c.kind === "skill" && installedSkills.some((t) => sameSkillName(t, nameTokens(c.name.split("/").pop()!)))),
  );
  for (const c of candidates) c.score = score(c);
  // The MCP registry has no popularity data; use npm weekly downloads for the strongest candidates.
  const mcpTop = candidates.filter((c) => c.kind === "mcp" && c.npmPackage).sort((a, b) => b.score - a.score).slice(0, 30);
  await Promise.all(
    mcpTop.map(async (c) => {
      c.weeklyDownloads = await npmWeeklyDownloads(c.npmPackage!);
      c.score = score(c);
    }),
  );
  await fetchDescriptions(candidates);
  if (opts.project) applyRelevance(candidates, opts.project);
  candidates = fold(candidates);
  candidates.sort((a, b) => b.score - a.score);
  // Scores are not comparable across kinds (skills have install counts, MCP entries do not),
  // so the limit applies per kind.
  const perKind = opts.limit ?? 15;
  const counts = new Map<Kind, number>();
  candidates = candidates.filter((c) => {
    const n = (counts.get(c.kind) ?? 0) + 1;
    counts.set(c.kind, n);
    return n <= perKind;
  });

  // Attach skills.sh partner risk (Gen / Socket / Snyk) for the skills we return.
  const bySource = new Map<string, Found[]>();
  for (const c of candidates) {
    if (c.kind !== "skill" || !c.origin.includes("skills.sh")) continue;
    const [o, r] = c.ref.split("/");
    const src = `${o}/${r}`;
    bySource.set(src, [...(bySource.get(src) ?? []), c]);
  }
  await Promise.all(
    [...bySource.entries()].map(async ([src, cs]) => {
      const risk = await partnerRiskSummary(src, cs.map((c) => c.ref.split("/")[2]!));
      for (const c of cs) c.partnerRisk = risk[c.ref.split("/")[2]!];
    }),
  );

  return {
    candidates: candidates.map(({ npmPackage: _npm, stale: _stale, origin, description, ...c }) => ({
      ...c,
      ...(description ? { description: sanitize(description, 200) } : {}),
      ...(origin.length > 1 ? { origin } : {}),
    })),
    errors,
  };
}

const META_WORDS = new Set(["mcp", "model", "context", "protocol", "server", "servers", "claude", "anthropic", "api", "ai", "agent", "agents", "llm", "tool", "tools"]);

export function isGenericQuery(q: string): boolean {
  const words = q.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  return words.length > 0 && words.every((w) => META_WORDS.has(w));
}

/**
 * Whether a candidate's own name or description mentions what it was found for.
 * Catalog search also matches on things like the repo name, so a popular but
 * unrelated item can match a query it has nothing to do with.
 */
export function onTopic(c: Pick<Candidate, "name" | "description" | "matchedQueries">): boolean {
  // Prefer the description: names often embed a catalog keyword ("foo-mcp-skill") without being about it.
  const text = (c.description || c.name).toLowerCase().replace(/[-_/]/g, " ");
  return c.matchedQueries.some((q) => {
    const all = q.toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length > 1);
    // "claude api" shouldn't make anything that says "Claude" on-topic; use the specific words when there are any.
    const specific = all.filter((w) => !META_WORDS.has(w));
    const words = specific.length ? specific : all;
    return words.length > 0 && words.some((w) => mentions(text, w));
  });
}

function score(c: Found): number {
  let s = c.matchedQueries.length * 2;
  if (c.installs) s += Math.log10(c.installs + 1);
  if (c.kind === "mcp") {
    // The registry has many near-duplicate entries; prefer ones whose name matches a query term,
    // and installable package distributions over unknown remotes.
    const n = c.name.toLowerCase();
    if (c.matchedQueries.some((q) => n.includes(q.toLowerCase().replace(/\s+/g, "-")))) s += 2;
    if (c.distribution?.includes("npm") || c.distribution?.includes("pypi")) s += 1;
    if (c.weeklyDownloads) s += Math.log10(c.weeklyDownloads + 1);
    if (c.stale) s -= 1;
  }
  return Math.round(s * 100) / 100;
}

/** Descriptions for the strongest skill and plugin candidates (frontmatter / manifest only, sanitized). */
async function fetchDescriptions(cands: Found[]) {
  const skills = cands.filter((c) => c.kind === "skill" && !c.description).sort((a, b) => b.score - a.score).slice(0, 30);
  await mapLimit(skills, 8, async (c) => {
    const [owner, repo, skill] = c.ref.includes(":") ? [] : c.ref.split("/");
    if (owner && repo && skill) c.description = await skillDescription(owner, repo, skill);
  });
  const plugins = cands.filter((c) => c.kind === "plugin" && !c.description).sort((a, b) => b.score - a.score).slice(0, 20);
  await mapLimit(plugins, 8, async (c) => {
    const [owner, repo] = c.ref.split(/[/:]/) as [string, string];
    c.description = await pluginDescription(owner, repo, c.ref.includes(":") ? c.ref.slice(c.ref.indexOf(":") + 1) : "");
  });
}

function applyRelevance(cands: Found[], project: ProjectContext & { languages?: string[] }) {
  const tech = projectTechSet(project, project.languages);
  for (const c of cands) {
    const r = relevance(c.name, c.description, tech, project.intent);
    let extra = 0;
    // The description doesn't mention anything it was searched for (and isn't saved by
    // matching the user's stated intent or the project's stack): likely off-topic.
    if (c.description && r.score <= 0 && !onTopic(c)) {
      extra -= 3;
      r.why.push("description doesn't mention the search terms");
    }
    c.score = Math.round((c.score + r.score + extra) * 100) / 100;
    if (r.why.length) c.why = r.why;
  }
}

/**
 * Fold near-duplicates (same topic name) and cap skills per source repo, so one
 * prolific repo or a pile of clones does not crowd out everything else.
 */
export function fold<T extends Candidate>(cands: T[], perRepo = 3): T[] {
  const sorted = [...cands].sort((a, b) => b.score - a.score);
  const byTopic = new Map<string, T>();
  const repoCount = new Map<string, T>();
  const repoN = new Map<string, number>();
  const out: T[] = [];
  for (const c of sorted) {
    const topic = `${c.kind}:${topicKey(c.name.split("/").pop() ?? c.name)}`;
    const lead = topic.endsWith(":") ? undefined : byTopic.get(topic);
    if (lead) {
      (lead.alternatives ??= []).push(c.ref);
      continue;
    }
    if (c.kind === "skill") {
      const repo = c.ref.split(/[/:]/).slice(0, 2).join("/");
      const n = (repoN.get(repo) ?? 0) + 1;
      repoN.set(repo, n);
      if (n > perRepo) {
        (repoCount.get(repo)!.alternatives ??= []).push(c.ref);
        continue;
      }
      if (n === 1) repoCount.set(repo, c);
    }
    byTopic.set(topic, c);
    out.push(c);
  }
  for (const c of out) if (c.alternatives) c.alternatives = c.alternatives.slice(0, 5);
  return out;
}

function nameTokens(name: string): Set<string> {
  return new Set(name.toLowerCase().split(/[^a-z0-9]+/).filter((t) => t.length > 1));
}

/**
 * The same skill under another name: same words in any order, or an installed name of two or more
 * words plus one extra word, usually a vendor prefix ("react-best-practices" vs "vercel-react-best-practices").
 * A one-word installed name ("react") never hides a longer candidate ("react-testing").
 */
export function sameSkillName(installed: Set<string>, candidate: Set<string>): boolean {
  if (!installed.size || ![...installed].every((t) => candidate.has(t))) return false;
  return candidate.size === installed.size || (installed.size >= 2 && candidate.size === installed.size + 1);
}
