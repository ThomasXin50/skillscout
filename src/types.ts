export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type RiskLevel = "safe" | "low" | "medium" | "high" | "critical" | "unknown";
export type Verdict = "allow" | "review" | "block";
/** What kind of capability a catalog entry is. */
export type Kind = "skill" | "mcp" | "plugin";

export const SEVERITY_ORDER: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/** A skill's location: a directory containing SKILL.md inside a GitHub repo. */
export interface SkillRef {
  owner: string;
  repo: string;
  /** Skill name (directory basename / frontmatter name), used when path is unknown. */
  skill: string;
  /** Path of the skill directory within the repo, if known. "" means repo root. */
  path?: string;
  /** Branch, tag, or commit to resolve. Defaults to the repo's HEAD. */
  ref?: string;
}

export interface SkillFile {
  path: string; // relative to the skill directory
  size: number;
  executable: boolean;
  content: Buffer;
}

export interface FetchedSkill {
  ref: SkillRef;
  sha: string;
  /** Path of the skill dir inside the repo ("" for root). */
  path: string;
  files: SkillFile[];
  /** Files skipped because of size/count limits. */
  skipped: { path: string; reason: string }[];
  contentHash: string;
  /** Local quarantine directory holding the fetched, never-executed copy. */
  quarantineDir: string;
}

export interface Finding {
  rule: string;
  severity: Severity;
  file: string;
  line?: number;
  message: string;
  /** Short, sanitized excerpt. Untrusted text: display only. */
  excerpt?: string;
}

export interface PartnerAudit {
  provider: string;
  status: string; // pass | warn | fail | ...
  risk?: string;
  summary?: string;
  auditedAt?: string;
}

export interface Provenance {
  stars?: number;
  forks?: number;
  createdAt?: string;
  pushedAt?: string;
  archived?: boolean;
  license?: string | null;
  ownerType?: string;
  notes: string[];
}

export interface LlmReview {
  status: "ok" | "skipped" | "refused" | "error";
  model?: string;
  risk?: RiskLevel;
  summary?: string;
  capabilities?: string[];
  matchesDescription?: boolean;
  findings?: Finding[];
  reason?: string;
  /** Paths the reviewer actually saw (files can be omitted for length). */
  reviewedFiles?: string[];
  /** Text files left out of the review for length. */
  omittedFiles?: string[];
}

export interface VetResult {
  kind: Kind;
  id: string;
  source: string; // owner/repo, npm package, registry name...
  path: string;
  /** Pinned identity: commit sha for skills, exact version for packages. */
  sha: string;
  contentHash: string;
  name: string;
  description: string;
  verdict: Verdict;
  risk: RiskLevel;
  reasons: string[];
  staticFindings: Finding[];
  llm: LlmReview;
  partnerAudits: PartnerAudit[];
  provenance: Provenance;
  files: { path: string; size: number; executable: boolean }[];
  skipped: { path: string; reason: string }[];
  /** For MCP servers: the registry entry version (may differ from the package version in `sha`). */
  registryVersion?: string;
  /** For MCP servers: the pinned config that install_mcp_server would write. */
  mcpInstall?: McpInstallPlan;
  vettedAt: string;
}

export interface McpInstallPlan {
  serverName: string;
  /** Entry for the "mcpServers" map of .mcp.json. Secrets are ${ENV} placeholders, never values. */
  config: Record<string, unknown>;
  requiredEnv: { name: string; secret: boolean; description?: string }[];
}

export interface LockEntry {
  kind: Kind;
  source: string;
  path: string;
  sha: string;
  contentHash: string;
  verdict: Verdict;
  risk: RiskLevel;
  installedAt: string;
  /** Set when the verdict was "block" and the user forced the install. (Lockfiles from before 0.3.0 carry `acknowledgedRisk` instead; it is ignored.) */
  forced?: true;
  registryVersion?: string;
}

export interface Lockfile {
  version: 1;
  entries: Record<string, LockEntry>;
}
