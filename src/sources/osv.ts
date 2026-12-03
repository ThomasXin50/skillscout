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
  results: { vulns?: { id: string; modified?: string }[]; next_page_token?: string }[];
}

const FAILED = "OSV lookup failed, so known malware and vulnerabilities were not checked";

/** `error` means the lookup did not run: the caller must not treat the package as checked. */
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
    return { findings: [], error: `${FAILED}: ${sanitize((e as Error).message, 120)}` };
  }
  // One answer per query, in order. Anything else cannot be matched to the packages asked about.
  if (!Array.isArray(batch?.results) || batch.results.length !== pkgs.length) return { findings: [], error: `${FAILED}: unexpected response` };

  const findings: Finding[] = [];
  batch.results.forEach((r, i) => {
    const p = pkgs[i]!;
    const ids = (r?.vulns ?? []).map((v) => String(v.id));
    const mal = ids.filter((id) => id.startsWith("MAL-"));
    if (mal.length) {
      findings.push({
        rule: "known-malicious-package",
        severity: "critical",
        file: p.via,
        message: `${p.name}@${p.version} is listed as malicious (${sanitize(mal.slice(0, 3).join(", "), 80)})`,
      });
    }
    // A known bug is not malice: it goes to review, never block on its own.
    const vulns = ids.filter((id) => !id.startsWith("MAL-"));
    if (vulns.length) {
      findings.push({
        rule: "known-vulnerability",
        severity: "medium",
        file: p.via,
        message: `${p.name}@${p.version} has ${vulns.length} known vulnerabilit${vulns.length === 1 ? "y" : "ies"}`,
        excerpt: sanitize(vulns.slice(0, 4).join(", "), 120),
      });
    }
    if (r?.next_page_token) {
      findings.push({ rule: "advisories-not-all-read", severity: "medium", file: p.via, message: `${p.name}@${p.version} has more advisories than OSV returned in one answer; the rest were not read` });
    }
  });
  return { findings };
}
