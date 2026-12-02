import { getJson } from "./http.js";
import { sanitize } from "../sanitize.js";
import type { Finding } from "../types.js";

/**
 * Known-vulnerability and known-malware lookups via OSV.dev.
 * OSV also carries the OpenSSF malicious-packages feed (ids starting "MAL-"),
 * which is the one signal here that indicates malice rather than a bug.
 */

export interface PkgVersion {
  ecosystem: "npm" | "PyPI";
  name: string;
  version: string;
  /** Where it came from, for the finding's file field. */
  via: string;
}

interface BatchResp {
  results: { vulns?: { id: string; modified?: string }[] }[];
}

interface VulnDetail {
  id: string;
  summary?: string;
  aliases?: string[];
  database_specific?: { severity?: string };
}

export async function osvFindings(pkgs: PkgVersion[]): Promise<{ findings: Finding[]; error?: string }> {
  if (pkgs.length === 0) return { findings: [] };
  let batch: BatchResp;
  try {
    batch = await getJson<BatchResp>(
      "https://api.osv.dev/v1/querybatch",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ queries: pkgs.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })) }),
      },
      20000,
    );
  } catch (e) {
    return { findings: [], error: `OSV lookup failed: ${(e as Error).message}` };
  }

  const findings: Finding[] = [];
  const details = new Map<string, Promise<VulnDetail | undefined>>();
  const detail = (id: string) => {
    if (!details.has(id)) details.set(id, getJson<VulnDetail>(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, {}, 10000).catch(() => undefined));
    return details.get(id)!;
  };

  await Promise.all(
    batch.results.map(async (r, i) => {
      const p = pkgs[i]!;
      const ids = (r.vulns ?? []).map((v) => v.id);
      if (!ids.length) return;
      const mal = ids.filter((id) => id.startsWith("MAL-"));
      if (mal.length) {
        findings.push({
          rule: "known-malicious-package",
          severity: "critical",
          file: p.via,
          message: `${p.name}@${p.version} is listed as malicious (${mal.slice(0, 3).join(", ")})`,
        });
      }
      const vulns = ids.filter((id) => !id.startsWith("MAL-"));
      if (!vulns.length) return;
      const ds = await Promise.all(vulns.slice(0, 5).map(detail));
      const sevs = ds.map((d) => (d?.database_specific?.severity ?? "").toUpperCase());
      const worst = ["CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"].find((s) => sevs.includes(s)) ?? "UNKNOWN";
      // A known bug is not malice: it goes to review, never block on its own.
      findings.push({
        rule: "known-vulnerability",
        severity: worst === "LOW" ? "low" : "medium",
        file: p.via,
        message: `${p.name}@${p.version} has ${vulns.length} known vulnerabilit${vulns.length === 1 ? "y" : "ies"} (worst: ${worst.toLowerCase()})`,
        excerpt: sanitize(vulns.slice(0, 4).join(", "), 120),
      });
    }),
  );
  return { findings };
}
