import type { Finding, LlmReview, PartnerAudit, RiskLevel, Severity, Verdict } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";

const RISK_RANK: Record<RiskLevel, number> = { safe: 0, low: 1, unknown: 2, medium: 2, high: 3, critical: 4 };

export function severityToRisk(s: Severity | undefined): RiskLevel {
  if (!s || s === "info") return "safe";
  return s;
}

export function normalizePartnerRisk(a: PartnerAudit): RiskLevel {
  const r = (a.risk ?? "").toLowerCase();
  if (["safe", "low", "medium", "high", "critical"].includes(r)) return r as RiskLevel;
  const s = a.status.toLowerCase();
  if (s === "pass") return "safe";
  if (s === "warn") return "medium";
  if (s === "fail") return "high";
  return "unknown";
}

export interface VerdictInput {
  staticFindings: Finding[];
  llm: LlmReview;
  partnerAudits: PartnerAudit[];
  /** True if the artifact contains executable code (scripts, a package, etc.). */
  hasCode: boolean;
  /** Short description of the code files, e.g. "3 code files, e.g. scripts/run.sh". */
  codeNote?: string;
  /** Extra kind-specific reasons that force at least "review". */
  reviewReasons?: string[];
}

/**
 * Policy:
 *  - any critical signal, or a high static finding  -> block
 *  - high from the reviewer model or partners        -> review (models/partners can be wrong; a human decides)
 *  - medium from anywhere                            -> review
 *  - no semantic review AND executable code          -> review (static rules alone are not enough for code)
 *  - otherwise                                       -> allow
 * "allow" never means "proven safe"; it means nothing we checked raised a flag.
 */
export function decide(input: VerdictInput): { verdict: Verdict; risk: RiskLevel; reasons: string[] } {
  const reasons: string[] = [];
  let risk: RiskLevel = "safe";
  const bump = (r: RiskLevel) => {
    if (RISK_RANK[r] > RISK_RANK[risk]) risk = r;
  };

  const staticMax = input.staticFindings.reduce<Severity>((m, f) => (SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[m] ? f.severity : m), "info");
  bump(severityToRisk(staticMax));
  let block = false;
  let review = false;

  const crit = input.staticFindings.filter((f) => f.severity === "critical");
  const high = input.staticFindings.filter((f) => f.severity === "high");
  if (crit.length) {
    block = true;
    reasons.push(`Static scan: ${crit.length} critical finding(s): ${uniq(crit.map((f) => f.rule)).join(", ")}.`);
  }
  if (high.length) {
    block = true;
    reasons.push(`Static scan: ${high.length} high finding(s): ${uniq(high.map((f) => f.rule)).join(", ")}.`);
  }
  const med = input.staticFindings.filter((f) => f.severity === "medium");
  if (med.length) {
    review = true;
    reasons.push(`Static scan: ${med.length} medium finding(s): ${uniq(med.map((f) => f.rule)).join(", ")}.`);
  }

  const llm = input.llm;
  if (llm.status === "ok" && llm.risk) {
    bump(llm.risk);
    if (llm.risk === "critical") {
      block = true;
      reasons.push("Semantic review rated it critical.");
    } else if (llm.risk === "high" || llm.risk === "medium") {
      review = true;
      reasons.push(`Semantic review rated it ${llm.risk}.`);
    }
    if (llm.matchesDescription === false) {
      review = true;
      reasons.push("Semantic review: behavior does not match the stated description.");
    }
  } else if (llm.status === "refused") {
    bump("high");
    review = true;
    reasons.push("Semantic reviewer refused to process the content.");
  } else if (input.hasCode) {
    bump("unknown");
    review = true;
    reasons.push(`No semantic review (${llm.status}: ${llm.reason ?? "n/a"}) and it contains ${input.codeNote ?? "executable code"}.`);
  }

  for (const a of input.partnerAudits) {
    const r = normalizePartnerRisk(a);
    if (r === "critical") {
      bump(r);
      block = true;
      reasons.push(`${a.provider} audit: critical.`);
    } else if (r === "high" || r === "medium") {
      bump(r);
      review = true;
      reasons.push(`${a.provider} audit: ${r}.`);
    }
  }

  for (const r of input.reviewReasons ?? []) {
    review = true;
    reasons.push(r);
  }

  const verdict: Verdict = block ? "block" : review ? "review" : "allow";
  if (verdict === "allow") reasons.push("No checks raised a flag. This is not proof of safety.");
  return { verdict, risk, reasons };
}

function uniq<T>(xs: T[]): T[] {
  return [...new Set(xs)];
}
