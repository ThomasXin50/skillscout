import { sanitize } from "./sanitize.js";
import { githubToken, searchPluginManifests, searchSkillFiles } from "./sources/github.js";
import { searchMcpRegistry } from "./sources/mcpRegistry.js";
import { npmWeeklyDownloads } from "./sources/packages.js";
import { partnerRiskSummary, searchSkillsSh } from "./sources/skillssh.js";
import type { Kind } from "./types.js";
import { mapLimit } from "./fetchSkill.js";
import { pluginDescription, projectTechSet, relevance, skillDescription, topicKey, type ProjectContext } from "./relevance.js";

export interface Candidate {
  kind: Kind;
  /** Pass this to vet_skill / vet_mcp_server. */
  ref: string;
  name: string;
  description?: string;
  origin: string[]; // which catalogs returned it
  matchedQueries: string[];
  installs?: number;
  partnerRisk?: Record<string, string>;
  distribution?: string[]; // mcp: npm, pypi, oci, remote
  /** mcp: npm package name, used for popularity. */
  npmPackage?: string;
  weeklyDownloads?: number;
  /** Why it ranks where it does (relevance to the project). */
  why?: string[];
  /** Near-duplicate candidates folded into this one. */
  alternatives?: string[];
  score: number;
}

export interface SearchOptions {
  queries: string[];
  kinds?: Kind[];
  limit?: number;
  includeGithub?: boolean;
  exclude?: string[]; // names already installed
  /** When given, candidates are re-ranked by fit with the project. */
  project?: ProjectContext & { languages?: string[] };
}

export async function search(opts: SearchOptions): Promise<{ candidates: Candidate[]; errors: string[] }> {
  const errors: string[] = [];
  const kinds = new Set<Kind>(opts.kinds ?? ["skill", "mcp", "plugin"]);
  if (kinds.has("plugin") && !(await githubToken())) {
    kinds.delete("plugin");
    if (opts.kinds?.includes("plugin")) errors.push("Plugin search needs a GitHub token (GITHUB_TOKEN or `gh auth login`).");
  }
  const queries = [...new Set(opts.queries.map((q) => q.trim()).filter(Boolean))].slice(0, 20);
  const exclude = new Set((opts.exclude ?? []).map((s) => s.toLowerCase()));
  const byRef = new Map<string, Candidate>();

  const add = (c: Omit<Candidate, "score" | "matchedQueries" | "origin">, origin: string, q: string) => {
    const key = `${c.kind}:${c.ref.toLowerCase()}`;
    const existing = byRef.get(key);
    if (existing) {
      if (!existing.matchedQueries.includes(q)) existing.matchedQueries.push(q);
      if (!existing.origin.includes(origin)) existing.origin.push(origin);
      existing.installs = Math.max(existing.installs ?? 0, c.installs ?? 0) || existing.installs;
      existing.description ??= c.description;
      return;
    }
    byRef.set(key, { ...c, origin: [origin], matchedQueries: [q], score: 0 });
  };

  await Promise.all(
    queries.map(async (q) => {
      const jobs: Promise<void>[] = [];
      if (kinds.has("skill")) {
        jobs.push(
          searchSkillsSh(q)
            .then((hits) => hits.slice(0, 12).forEach((h) => add({ kind: "skill", ref: h.id, name: h.name, installs: h.installs }, "skills.sh", q)))
            .catch((e) => void errors.push(`skills.sh "${q}": ${(e as Error).message}`)),
        );
        if (opts.includeGithub) {
          jobs.push(
            searchSkillFiles(q, 8)
              .then((hits) =>
                hits.forEach((h) => {
                  const dir = h.path.replace(/\/?SKILL\.md$/, "");
                  const name = dir.split("/").pop() || h.repo;
                  add({ kind: "skill", ref: `${h.owner}/${h.repo}:${dir}`, name }, "github", q);
                }),
              )
              .catch((e) => void errors.push(`github "${q}": ${(e as Error).message}`)),
          );
        }
      }
      if (kinds.has("plugin") && !isGenericQuery(q)) {
        jobs.push(
          searchPluginManifests(q, 10)
            .then((hits) =>
              hits.forEach((h) =>
                add({ kind: "plugin", ref: h.path ? `${h.owner}/${h.repo}:${h.path}` : `${h.owner}/${h.repo}`, name: h.path.split("/").pop() || h.repo }, "github", q),
              ),
            )
            .catch((e) => void errors.push(`github plugins "${q}": ${(e as Error).message}`)),
        );
      }
      // Every registry entry is an MCP server, so a query made only of words like "mcp" or "server"
      // matches the whole registry and returns arbitrary (alphabetical) entries.
      if (kinds.has("mcp") && !isGenericQuery(q)) {
        jobs.push(
          searchMcpRegistry(q, 15)
            .then((servers) =>
              servers.forEach((s) =>
                add(
                  {
                    kind: "mcp",
                    ref: s.name,
                    name: s.name,
                    description: sanitize(s.description, 200),
                    distribution: [...new Set([...(s.packages ?? []).map((p) => p.registryType), ...((s.remotes?.length ?? 0) ? ["remote"] : [])])],
                    npmPackage: s.packages?.find((p) => p.registryType === "npm")?.identifier,
                  },
                  "mcp-registry",
                  q,
                ),
              ),
            )
            .catch((e) => void errors.push(`mcp-registry "${q}": ${(e as Error).message}`)),
        );
      }
      await Promise.all(jobs);
    }),
  );

  let candidates = [...byRef.values()].filter((c) => !exclude.has(c.name.toLowerCase()) && !exclude.has(c.ref.toLowerCase()));
  for (const c of candidates) c.score = score(c);
  // The MCP registry has no popularity data; use npm weekly downloads for the strongest candidates.
  const mcpTop = candidates.filter((c) => c.kind === "mcp" && c.npmPackage).sort((a, b) => b.score - a.score).slice(0, 30);
  await Promise.all(
    mcpTop.map(async (c) => {
      c.weeklyDownloads = await npmWeeklyDownloads(c.npmPackage!);
      c.score = score(c);
    }),
  );
  if (opts.project) await applyRelevance(candidates, opts.project);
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
  const bySource = new Map<string, Candidate[]>();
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

  return { candidates, errors };
}

const META_WORDS = new Set(["mcp", "model", "context", "protocol", "server", "servers", "claude", "anthropic", "api", "ai", "agent", "agents", "llm", "tool", "tools"]);

export function isGenericQuery(q: string): boolean {
  const words = q.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  return words.length > 0 && words.every((w) => META_WORDS.has(w));
}

/** Loose stem match, so "testing" matches "test-driven" and "tests". */
function mentions(text: string, word: string): boolean {
  const stem = word.length > 5 ? word.slice(0, Math.max(4, word.length - 3)) : word;
  return new RegExp(`(^|[^a-z0-9])${stem.replace(/[.+#]/g, "\\$&")}`).test(text);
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

function score(c: Candidate): number {
  let s = c.matchedQueries.length * 2;
  if (c.installs) s += Math.log10(c.installs + 1);
  if (c.origin.length > 1) s += 1;
  if (c.kind === "mcp") {
    // The registry has many near-duplicate entries; prefer ones whose name matches a query term,
    // and installable package distributions over unknown remotes.
    const n = c.name.toLowerCase();
    if (c.matchedQueries.some((q) => n.includes(q.toLowerCase().replace(/\s+/g, "-")))) s += 2;
    if (c.distribution?.includes("npm") || c.distribution?.includes("pypi")) s += 1;
    if (/^io\.github\./.test(n)) s += 0.5;
    if (c.weeklyDownloads) s += Math.log10(c.weeklyDownloads + 1);
  }
  return Math.round(s * 100) / 100;
}

async function applyRelevance(cands: Candidate[], project: ProjectContext & { languages?: string[] }) {
  const tech = projectTechSet(project, project.languages);
  // Descriptions for the strongest skill candidates (frontmatter only, sanitized).
  const skills = cands.filter((c) => c.kind === "skill" && !c.description).sort((a, b) => b.score - a.score).slice(0, 30);
  await mapLimit(skills, 8, async (c) => {
    const [owner, repo, skill] = c.ref.includes(":") ? [] : c.ref.split("/");
    if (owner && repo && skill) c.description = await skillDescription(owner, repo, skill);
  });
  const plugins = cands.filter((c) => c.kind === "plugin" && !c.description).sort((a, b) => b.score - a.score).slice(0, 20);
  await mapLimit(plugins, 8, async (c) => {
    const [owner, repo, path = ""] = c.ref.split(/[/:]/, 3) as [string, string, string?];
    c.description = await pluginDescription(owner, repo, c.ref.includes(":") ? c.ref.slice(c.ref.indexOf(":") + 1) : path);
  });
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
export function fold(cands: Candidate[], perRepo = 3): Candidate[] {
  const sorted = [...cands].sort((a, b) => b.score - a.score);
  const byTopic = new Map<string, Candidate>();
  const repoCount = new Map<string, Candidate>();
  const repoN = new Map<string, number>();
  const out: Candidate[] = [];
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
