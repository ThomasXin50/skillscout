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

interface VulnDetail {
  affected?: { ranges?: { events?: Record<string, string>[] }[] }[];
}

/**
 * Malware lookup by name alone, for dependencies whose version is not resolved.
 * A package that is malicious in every version (a typosquat) is critical, as above.
 * One that had malicious releases among good ones (a hijacked project) is medium:
 * without a version there is no telling which one would be installed.
 * Other advisories are ignored here, since most of them will not apply to the version installed.
 */
export async function osvMalicious(pkgs: Omit<PkgVersion, "version">[]): Promise<{ findings: Finding[]; error?: string }> {
  if (pkgs.length === 0) return { findings: [] };
  let batch: BatchResp;
  try {
    batch = await getJson<BatchResp>(
      "https://api.osv.dev/v1/querybatch",
      { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ queries: pkgs.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem } })) }) },
      20000,
    );
  } catch (e) {
    return { findings: [], error: `${FAILED}: ${sanitize((e as Error).message, 120)}` };
  }
  if (!Array.isArray(batch?.results) || batch.results.length !== pkgs.length) return { findings: [], error: `${FAILED}: unexpected response` };

  const perPkg = await Promise.all(
    batch.results.map(async (r, i): Promise<Finding[]> => {
      const p = pkgs[i]!;
      const name = sanitize(p.name, 80);
      const out: Finding[] = [];
      if (r?.next_page_token) {
        out.push({ rule: "advisories-not-all-read", severity: "medium", file: p.via, message: `${name} has more advisories than OSV returned in one answer; the rest were not read` });
      }
      const mal = (r?.vulns ?? []).map((v) => String(v.id)).filter((id) => id.startsWith("MAL-"));
      if (!mal.length) return out;
      const ids = sanitize(mal.slice(0, 3).join(", "), 80);
      // "introduced: 0" with no end means every version. Read from the advisory itself; if that fails, the weaker claim stands.
      const everyVersion = await Promise.all(
        mal.slice(0, 3).map(async (id) => {
          try {
            const d = await getJson<VulnDetail>(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, {}, 10000);
            return (d.affected ?? []).some((a) => (a.ranges ?? []).some((g) => g.events?.some((e) => e.introduced === "0") && !g.events.some((e) => e.fixed || e.last_affected || e.limit)));
          } catch {
            return false;
          }
        }),
      );
      out.push(
        everyVersion.includes(true)
          ? { rule: "known-malicious-package", severity: "critical", file: p.via, message: `${name} is listed as malicious (${ids})` }
          : { rule: "malicious-versions-exist", severity: "medium", file: p.via, message: `Some versions of ${name} are listed as malicious (${ids}); which version gets installed was not resolved` },
      );
      return out;
    }),
  );
  return { findings: perPkg.flat() };
}
