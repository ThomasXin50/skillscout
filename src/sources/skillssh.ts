import { getJson } from "./http.js";
import { sanitize } from "../sanitize.js";
import type { PartnerAudit } from "../types.js";

const BASE = process.env.SKILLS_API_URL || "https://skills.sh";

export interface SkillsShHit {
  id: string; // owner/repo/skill
  source: string; // owner/repo
  skill: string;
  name: string;
  installs: number;
}

export async function searchSkillsSh(query: string): Promise<SkillsShHit[]> {
  const data = await getJson<{
    skills: { id: string; source: string; skillId?: string; name: string; installs: number }[];
  }>(`${BASE}/api/search?${new URLSearchParams({ q: query })}`);
  return (data.skills ?? [])
    .filter((s) => typeof s.id === "string" && s.id.split("/").length === 3)
    .map((s) => ({
      id: sanitize(s.id, 200),
      source: sanitize(s.source, 200),
      skill: sanitize(s.skillId ?? s.id.split("/")[2], 100),
      name: sanitize(s.name, 100),
      installs: Number(s.installs) || 0,
    }));
}

/** Compact partner risk per skill, batched by source repo. */
export async function partnerRiskSummary(
  source: string,
  skills: string[],
): Promise<Record<string, Record<string, string>>> {
  if (skills.length === 0) return {};
  try {
    const data = await getJson<Record<string, Record<string, { risk?: string }>>>(
      `https://www.skills.sh/tele/audit?${new URLSearchParams({ source, skills: skills.join(",") })}`,
      {},
      5000,
    );
    const out: Record<string, Record<string, string>> = {};
    for (const [skill, providers] of Object.entries(data ?? {})) {
      out[skill] = {};
      for (const [p, v] of Object.entries(providers ?? {})) out[skill][sanitize(p, 20)] = sanitize(v?.risk ?? "unknown", 20);
    }
    return out;
  } catch {
    return {};
  }
}

/** Detailed partner audits (Gen Agent Trust Hub, Socket, Snyk) for one skill. */
export async function partnerAudits(source: string, skill: string): Promise<PartnerAudit[]> {
  try {
    const data = await getJson<{
      audits?: { provider: string; status: string; summary?: string; riskLevel?: string; auditedAt?: string }[];
    }>(`${BASE}/api/v1/skills/audit/${encodeURIComponent(source)}/${encodeURIComponent(skill)}`, {}, 5000);
    return (data.audits ?? []).map((a) => ({
      provider: sanitize(a.provider, 60),
      status: sanitize(a.status, 20),
      risk: a.riskLevel ? sanitize(a.riskLevel, 20) : undefined,
      summary: sanitize(a.summary, 300),
      auditedAt: sanitize(a.auditedAt, 40),
    }));
  } catch {
    return [];
  }
}
