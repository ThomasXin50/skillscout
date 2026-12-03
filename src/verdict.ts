import type { Finding, LlmReview, PartnerAudit, RiskLevel, Severity, Verdict } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";
import { sanitize } from "./sanitize.js";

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
  /**
   * Paths of the code files. When given, a model review that did not read all
   * of them (files are omitted for length) forces at least "review".
   */
  codeFiles?: string[];
  /** Extra kind-specific reasons that force at least "review". */
  reviewReasons?: string[];
  /**
   * Packaged code only (MCP packages): a clean model review may lower a static
   * block to "review". Security tools trip pattern rules with their own
   * signatures; the model can tell a detection pattern from a payload.
   */
  reviewMayDowngradeStatic?: boolean;
}

/** Signals a model review never overrules. */
const NEVER_DOWNGRADE = new Set(["known-malicious-package", "hidden-unicode", "bundled-binary"]);
const DOC_FILE = /\.(md|mdx|markdown|txt)$/i;

/** Why a static block may not be downgraded, or undefined if it may. */
export function downgradeBlocker(input: VerdictInput): string | undefined {
  const llm = input.llm;
  if (!input.reviewMayDowngradeStatic) return "not packaged code";
  if (llm.status !== "ok") return "no model review";
  if (llm.risk !== "safe" && llm.risk !== "low") return `model review rated it ${llm.risk}`;
  if (llm.matchesDescription === false) return "behavior does not match the description";
  if ((llm.findings ?? []).some((f) => f.severity === "high" || f.severity === "critical")) return "model review raised its own high finding";
  const blocking = input.staticFindings.filter((f) => f.severity === "critical" || f.severity === "high");
  const seen = new Set(llm.reviewedFiles ?? []);
  for (const f of blocking) {
    if (NEVER_DOWNGRADE.has(f.rule)) return `${f.rule} is never overruled`;
    if (DOC_FILE.test(f.file)) return `finding in ${f.file}, which is documentation or a tool description`;
    if (!seen.has(f.file)) return `${f.file} was not part of the model review`;
  }
  return undefined;
}

/**
 * Policy:
 *  - any critical signal, or a high static finding  -> block
 *  - high from the reviewer model or partners        -> review (models/partners can be wrong; a human decides)
 *  - medium from anywhere                            -> review
 *  - no semantic review AND executable code          -> review (static rules alone are not enough for code)
 *  - semantic review that skipped some code files    -> review (a partial review is not a clean one)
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
    const seen = new Set(llm.reviewedFiles ?? []);
    const unreviewed = (input.codeFiles ?? []).filter((p) => !seen.has(p));
    if (unreviewed.length) {
      bump("unknown");
      review = true;
      reasons.push(
        `Semantic review did not read ${unreviewed.length} of ${input.codeFiles!.length} code file(s), e.g. ${unreviewed.slice(0, 2).map((p) => sanitize(p, 80)).join(", ")}. Its rating covers only the files it read.`,
      );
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

  if (block) {
    const blockedByStaticOnly =
      !(llm.status === "ok" && llm.risk === "critical") &&
      !input.partnerAudits.some((a) => normalizePartnerRisk(a) === "critical") &&
      input.staticFindings.some((f) => f.severity === "critical" || f.severity === "high");
    if (blockedByStaticOnly && downgradeBlocker(input) === undefined) {
      block = false;
      review = true;
      risk = "medium";
      reasons.push(
        `Lowered from block to review: the static rules matched in package code, but the separate model review read those files and rated the package ${llm.risk}. ` +
          "This is common for security tools, whose detection patterns contain the strings they look for. Check the static findings before installing.",
      );
    }
  }

  const verdict: Verdict = block ? "block" : review ? "review" : "allow";
  if (verdict === "allow") reasons.push("No checks raised a flag. This is not proof of safety.");
  return { verdict, risk, reasons };
}

function uniq<T>(xs: T[]): T[] {
  return [...new Set(xs)];
}
