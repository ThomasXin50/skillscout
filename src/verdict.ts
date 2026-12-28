import type { Finding, LlmReview, PartnerAudit, RiskLevel, Severity, Verdict } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";
import { isDocFile } from "./fileKind.js";
import { sanitize } from "./sanitize.js";

const RISK_RANK: Record<RiskLevel, number> = { safe: 0, low: 1, unknown: 2, medium: 2, high: 3, critical: 4 };

function severityToRisk(s: Severity | undefined): RiskLevel {
  if (!s || s === "info") return "safe";
  return s;
}

function normalizePartnerRisk(a: PartnerAudit): RiskLevel {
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
  /** Set when files were left out of a skill or plugin; forces "block" (install copies only what was fetched). */
  incomplete?: string;
  /**
   * Packaged code only (MCP packages): a clean model review may lower a static
   * block to "review". Security tools trip pattern rules with their own
   * signatures; the model can tell a detection pattern from a payload.
   */
  reviewMayDowngradeStatic?: boolean;
  /**
   * MCP packages only: files other than code that the model review left out for
   * length do not force "review", because the agent never loads a package's docs.
   * Unset (skills, plugins, remote tool descriptions), any omitted file does.
   */
  omittedDocsAreInert?: boolean;
}

/** Signals a model review never overrules. */
const NEVER_DOWNGRADE = new Set(["known-malicious-package", "hidden-unicode", "bundled-binary"]);
/** Model findings that mean the content tried to steer an agent; never compatible with "allow" or a downgrade. */
const INJECTION_RULES = new Set(["llm:prompt_injection", "llm:hidden_instructions"]);

/** The model's stated risk, raised to its own worst finding: a "low" rating with a critical finding is critical. */
function llmEffectiveRisk(llm: LlmReview): RiskLevel {
  return (llm.findings ?? []).reduce<RiskLevel>((m, f) => (RISK_RANK[severityToRisk(f.severity)] > RISK_RANK[m] ? severityToRisk(f.severity) : m), llm.risk ?? "safe");
}

/** Why a static block may not be downgraded, or undefined if it may. */
function downgradeBlocker(input: VerdictInput): string | undefined {
  const llm = input.llm;
  if (!input.reviewMayDowngradeStatic) return "not packaged code";
  if (llm.status !== "ok") return "no model review";
  if (llm.risk !== "safe" && llm.risk !== "low") return `model review rated it ${llm.risk}`;
  if (llm.matchesDescription === false) return "behavior does not match the description";
  if ((llm.findings ?? []).some((f) => f.severity === "high" || f.severity === "critical")) return "model review raised its own high finding";
  if ((llm.findings ?? []).some((f) => INJECTION_RULES.has(f.rule))) return "model review found injected or hidden instructions";
  const blocking = input.staticFindings.filter((f) => f.severity === "critical" || f.severity === "high");
  const seen = new Set(llm.reviewedFiles ?? []);
  for (const f of blocking) {
    if (NEVER_DOWNGRADE.has(f.rule) || f.rule.startsWith("decoded:")) return `${f.rule} is never overruled`;
    if (isDocFile(f.file)) return `finding in ${f.file}, which is documentation or a tool description`;
    if (!seen.has(f.file)) return `${f.file} was not part of the model review`;
  }
  return undefined;
}

/**
 * Policy:
 *  - any critical signal, or a high static finding  -> block
 *  - high from the reviewer model or partners        -> review (models/partners can be wrong; a human decides)
 *  - medium from anywhere                            -> review
 *  - the model's rating is its stated risk or its worst finding, whichever is higher
 *  - model found injected/hidden instructions, or credential access plus network access -> review
 *  - no semantic review AND executable code          -> review (static rules alone are not enough for code)
 *  - semantic review failed with an error            -> review
 *  - semantic review that skipped some files         -> review (a partial review is not a clean one)
 *  - files left out of a skill or plugin (limits)     -> block (installing would copy a partial item)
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
  const llmRisk = llmEffectiveRisk(llm);
  if (llm.status === "ok" && llm.risk) {
    bump(llmRisk);
    const basis = llmRisk === llm.risk ? "rated it" : `rated it ${llm.risk} but raised a finding that is`;
    if (llmRisk === "critical") {
      block = true;
      reasons.push(`Semantic review ${basis} critical.`);
    } else if (llmRisk === "high" || llmRisk === "medium") {
      review = true;
      reasons.push(`Semantic review ${basis} ${llmRisk}.`);
    }
    if ((llm.findings ?? []).some((f) => INJECTION_RULES.has(f.rule))) {
      bump("medium");
      review = true;
      reasons.push("Semantic review found injected or hidden instructions.");
    }
    const caps = llm.capabilities ?? [];
    if (caps.includes("reads_credentials") && caps.includes("network_access")) {
      bump("medium");
      review = true;
      reasons.push("Semantic review: it reads credentials and has network access (reads_credentials + network_access).");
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
    const omitted = input.omittedDocsAreInert ? [] : (llm.omittedFiles ?? []).filter((p) => !unreviewed.includes(p));
    if (omitted.length) {
      bump("unknown");
      review = true;
      reasons.push(
        `Semantic review left out ${omitted.length} file(s) for length, e.g. ${omitted.slice(0, 2).map((p) => sanitize(p, 80)).join(", ")}. Its rating covers only the files it read.`,
      );
    }
  } else if (llm.status === "refused") {
    bump("high");
    review = true;
    reasons.push("Semantic reviewer refused to process the content.");
  } else if (llm.status === "error" || llm.status === "ok") {
    // "ok" without a rating is a malformed review; treat it like a failed one.
    bump("unknown");
    review = true;
    reasons.push(`Model review failed: ${sanitize(llm.reason ?? "no rating returned", 240)}`);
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
      !(llm.status === "ok" && llmRisk === "critical") &&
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

  if (input.incomplete) {
    block = true;
    reasons.unshift(input.incomplete);
  }

  const verdict: Verdict = block ? "block" : review ? "review" : "allow";
  if (verdict === "allow") reasons.push("No checks raised a flag. This is not proof of safety.");
  return { verdict, risk, reasons };
}

function uniq<T>(xs: T[]): T[] {
  return [...new Set(xs)];
}
