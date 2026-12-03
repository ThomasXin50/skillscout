import type { SkillRef } from "./types.js";

const NAME = /^[A-Za-z0-9_.-]+$/;
const OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;

/**
 * Parse a skill reference. Accepted forms:
 *   owner/repo/skill                 (skills.sh id; skill dir located by name)
 *   owner/repo/skill@ref
 *   owner/repo:path/to/skill-dir     (explicit path; "owner/repo:" = repo root)
 *   owner/repo:path/to/skill-dir@ref
 *   https://github.com/owner/repo/tree/<ref>/path/to/skill-dir
 */
export function parseSkillRef(input: string): SkillRef {
  const raw = input.trim();

  const gh = raw.match(/^https?:\/\/github\.com\/([^/]+)\/([^/]+)\/(?:tree|blob)\/([^/]+)\/?(.*)$/);
  if (gh) {
    const [, owner, repo, ref, rest] = gh as unknown as [string, string, string, string, string];
    const path = rest.replace(/\/?SKILL\.md$/i, "").replace(/\/$/, "");
    return validate({ owner, repo, ref, path, skill: basename(path) || repo });
  }

  let body = raw;
  let ref: string | undefined;
  const at = body.lastIndexOf("@");
  if (at > 0) {
    ref = body.slice(at + 1);
    body = body.slice(0, at);
  }

  const colon = body.indexOf(":");
  if (colon > 0) {
    const [owner, repo] = body.slice(0, colon).split("/");
    const path = body.slice(colon + 1).replace(/\/?SKILL\.md$/i, "").replace(/^\/|\/$/g, "");
    return validate({ owner: owner ?? "", repo: repo ?? "", path, ref, skill: basename(path) || repo || "" });
  }

  const parts = body.split("/");
  if (parts.length !== 3) {
    throw new Error(
      `Unrecognized skill reference "${input}". Use owner/repo/skill, owner/repo:path/to/dir, or a github.com tree URL.`,
    );
  }
  const [owner, repo, skill] = parts as [string, string, string];
  return validate({ owner, repo, skill, ref });
}

function validate(r: SkillRef): SkillRef {
  if (!OWNER.test(r.owner)) throw new Error(`Invalid GitHub owner: ${r.owner}`);
  if (!NAME.test(r.repo)) throw new Error(`Invalid GitHub repo: ${r.repo}`);
  if (!NAME.test(r.skill)) throw new Error(`Invalid skill name: ${r.skill}`);
  if (r.ref !== undefined && !/^[A-Za-z0-9_./-]{1,100}$/.test(r.ref)) throw new Error(`Invalid ref: ${r.ref}`);
  if (r.path !== undefined && (r.path.split("/").includes("..") || r.path.startsWith("/")))
    throw new Error(`Invalid path: ${r.path}`);
  return r;
}

function basename(p: string): string {
  const parts = p.split("/").filter(Boolean);
  return parts[parts.length - 1] ?? "";
}

/**
 * Vet-cache id. A ref with an explicit path keeps it ("owner/repo:path"), so two
 * skill directories with the same basename in one repo never share a vet result.
 */
export function refId(r: { owner: string; repo: string; skill: string; path?: string }): string {
  return r.path === undefined ? `${r.owner}/${r.repo}/${r.skill}` : `${r.owner}/${r.repo}:${r.path}`;
}
