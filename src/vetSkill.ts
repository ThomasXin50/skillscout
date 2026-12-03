import { fetchSkill, parseFrontmatter } from "./fetchSkill.js";
import { refId } from "./ref.js";
import { sanitize } from "./sanitize.js";
import { llmReview } from "./scan/llm.js";
import { scanFiles } from "./scan/rules.js";
import { repoProvenance, resolveCommit } from "./sources/github.js";
import { partnerAudits } from "./sources/skillssh.js";
import { decide } from "./verdict.js";
import { loadReusableVet, saveVet } from "./vetCache.js";
import type { FetchedSkill, SkillRef, VetResult } from "./types.js";

const CODE_EXT = /\.(sh|bash|zsh|fish|py|js|mjs|cjs|ts|rb|pl|php|ps1|bat|cmd|go|rs|lua)$/i;

/**
 * `fetched` is undefined on a cache hit: a commit is immutable, so a verdict for
 * the same id + commit + path is reused without downloading anything, unless it
 * came from another skillscout version or lacks a model review that is now possible.
 * install_skill always re-downloads and checks the content hash.
 */
export async function vetSkill(ref: SkillRef, opts: { refresh?: boolean } = {}): Promise<{ result: VetResult; fetched?: FetchedSkill }> {
  const id = refId(ref);
  if (!opts.refresh) {
    const sha = await resolveCommit(ref.owner, ref.repo, ref.ref);
    const cached = await loadReusableVet("skill", id, sha);
    if (cached && (ref.path === undefined || ref.path === cached.path)) return { result: cached };
    ref = { ...ref, ref: sha }; // pin so the download below matches the commit we looked up
  }
  const fetched = await fetchSkill(ref);

  const skillMd = fetched.files.find((f) => f.path === "SKILL.md");
  const fm = skillMd ? parseFrontmatter(skillMd.content.toString("utf8")) : {};
  const name = sanitize(fm.name ?? ref.skill, 100);
  const description = sanitize(fm.description ?? "", 1200);

  const staticFindings = scanFiles(fetched.files);
  for (const s of fetched.skipped) {
    staticFindings.push({ rule: "not-scanned", severity: "medium", file: s.path, message: `Not scanned: ${s.reason}` });
  }

  const codeFiles = fetched.files.filter((f) => f.executable || CODE_EXT.test(f.path)).map((f) => f.path);
  const hasCode = codeFiles.length > 0;
  const codeNote = `${codeFiles.length} code file(s) that run or get copied into your project, e.g. ${codeFiles.slice(0, 2).join(", ")}`;
  const [llm, audits, provenance] = await Promise.all([
    llmReview({ kind: "skill", name, description, files: fetched.files }),
    partnerAudits(`${ref.owner}/${ref.repo}`, ref.skill),
    repoProvenance(ref.owner, ref.repo),
  ]);
  if (audits.length) {
    provenance.notes.push("Partner audits (skills.sh) apply to the version skills.sh indexed, which may differ from this commit.");
  }

  const { verdict, risk, reasons } = decide({
    staticFindings,
    llm,
    partnerAudits: audits,
    hasCode,
    codeNote,
    codeFiles,
  });

  const result: VetResult = {
    kind: "skill",
    id,
    source: `${ref.owner}/${ref.repo}`,
    path: fetched.path,
    sha: fetched.sha,
    contentHash: fetched.contentHash,
    name,
    description,
    verdict,
    risk,
    reasons,
    staticFindings: [...staticFindings, ...(llm.findings ?? [])],
    llm: { ...llm, findings: undefined },
    partnerAudits: audits,
    provenance,
    files: fetched.files.map((f) => ({ path: f.path, size: f.size, executable: f.executable })),
    skipped: fetched.skipped,
    vettedAt: new Date().toISOString(),
  };
  await saveVet(result);
  return { result, fetched };
}
