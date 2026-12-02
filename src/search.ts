import { sanitize } from "./sanitize.js";
import { githubToken, searchPluginManifests, searchSkillFiles } from "./sources/github.js";
import { searchMcpRegistry } from "./sources/mcpRegistry.js";
import { npmWeeklyDownloads } from "./sources/packages.js";
import { partnerRiskSummary, searchSkillsSh } from "./sources/skillssh.js";
import type { Kind } from "./types.js";
import { mapLimit } from "./fetchSkill.js";
import { projectTechSet, relevance, skillDescription, topicKey, type ProjectContext } from "./relevance.js";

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
      if (kinds.has("plugin")) {
        jobs.push(
          searchPluginManifests(q, 10)
            .then((hits) =>
              hits.forEach((h) =>
                add({ kind: "plugin", ref: `${h.owner}/${h.repo}:${h.path}`, name: h.path.split("/").pop() || h.repo }, "github", q),
              ),
            )
            .catch((e) => void errors.push(`github plugins "${q}": ${(e as Error).message}`)),
        );
      }
      if (kinds.has("mcp")) {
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
  for (const c of cands) {
    const r = relevance(c.name, c.description, tech, project.intent);
    c.score = Math.round((c.score + r.score) * 100) / 100;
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
