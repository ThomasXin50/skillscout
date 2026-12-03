import { join } from "node:path";
import { hashInstalledDir, readLock } from "./install.js";
import { skillsDir, type Client, type Scope } from "./paths.js";
import { getMcpServer } from "./sources/mcpRegistry.js";
import { resolveCommit } from "./sources/github.js";
import { vetMcp } from "./vetMcp.js";
import { vetSkill } from "./vetSkill.js";
import { fetchSkill } from "./fetchSkill.js";
import { vetPlugin } from "./vetPlugin.js";
import type { Kind, Verdict } from "./types.js";

export interface UpdateReport {
  key: string;
  kind: Kind;
  pinned: string;
  latest?: string;
  status: "up-to-date" | "update-available" | "changed-upstream" | "unverified" | "modified-locally" | "missing" | "error";
  newVerdict?: Verdict;
  newReasons?: string[];
  changedFiles?: { added: string[]; removed: string[]; changed: string[] };
  detail?: string;
}

/**
 * Compare each locked entry with upstream. Updates are re-vetted but never
 * applied automatically: a skill or server that was safe can turn hostile
 * in a later version, so every upgrade goes through the same gate.
 */
export async function checkUpdates(projectDir: string, scope: Scope, client: Client = "claude"): Promise<UpdateReport[]> {
  const lock = await readLock(scope, projectDir, client);
  const out: UpdateReport[] = [];

  for (const [key, e] of Object.entries(lock.entries)) {
    try {
      if (e.kind === "plugin") {
        const [owner, repo] = e.source.split("/") as [string, string];
        const head = await resolveCommit(owner, repo);
        if (head === e.sha) {
          out.push({ key, kind: "plugin", pinned: e.sha, latest: head, status: "up-to-date" });
          continue;
        }
        const v = await vetPlugin({ owner, repo, skill: e.path.split("/").pop() || repo, path: e.path, ref: head });
        out.push({
          key,
          kind: "plugin",
          pinned: e.sha,
          latest: head,
          status: v.contentHash === e.contentHash ? "up-to-date" : "update-available",
          ...(v.contentHash === e.contentHash ? { detail: "Repo changed but this plugin's files did not." } : {
            newVerdict: v.verdict,
            newReasons: v.reasons,
            detail: `To upgrade: install_plugin with ref "${e.source}:${e.path}" and sha "${head}".`,
          }),
        });
        continue;
      }
      if (e.kind === "skill") {
        const name = key.slice("skill:".length);
        const dir = join(skillsDir(scope, projectDir, client), name);
        const local = await hashInstalledDir(dir).catch(() => undefined);
        if (!local) {
          out.push({ key, kind: "skill", pinned: e.sha, status: "missing", detail: `${dir} not found` });
          continue;
        }
        if (local !== e.contentHash) {
          out.push({ key, kind: "skill", pinned: e.sha, status: "modified-locally", detail: "Installed files differ from what was vetted. Re-install or re-vet." });
          continue;
        }
        const [owner, repo] = e.source.split("/") as [string, string];
        const head = await resolveCommit(owner, repo);
        if (head === e.sha) {
          out.push({ key, kind: "skill", pinned: e.sha, latest: head, status: "up-to-date" });
          continue;
        }
        // Same id shape install_skill derives from "owner/repo:path", so the vet cache lines up.
        const ref = { owner, repo, skill: e.path.split("/").pop() || repo, path: e.path, ref: head };
        const { result } = await vetSkill(ref);
        if (result.contentHash === e.contentHash) {
          out.push({ key, kind: "skill", pinned: e.sha, latest: head, status: "up-to-date", detail: "Repo changed but this skill's files did not." });
          continue;
        }
        const oldFiles = await localFileHashes(dir);
        const fetched = await fetchSkill(ref);
        const newFiles = new Map(fetched.files.map((f) => [f.path, f.content.toString("base64")]));
        out.push({
          key,
          kind: "skill",
          pinned: e.sha,
          latest: head,
          status: "update-available",
          newVerdict: result.verdict,
          newReasons: result.reasons,
          changedFiles: diff(oldFiles, newFiles),
          detail: `To upgrade: install_skill with ref "${e.source}:${e.path}" and sha "${head}".`,
        });
      } else {
        const isRemote = e.path.startsWith("remote:");
        const entry = await getMcpServer(e.source);
        const sameVersion = entry.version === (e.registryVersion ?? e.sha);
        if (sameVersion && !isRemote) {
          out.push({ key, kind: "mcp", pinned: e.sha, latest: e.sha, status: "up-to-date" });
          continue;
        }
        // Remote servers can change their tools without a new version, so always re-probe them.
        const v = await vetMcp(e.source, { version: entry.version, prefer: isRemote ? "remote" : "package" });
        if (sameVersion && isRemote) {
          if (v.files.length === 0) {
            out.push({ key, kind: "mcp", pinned: e.sha, status: "unverified", detail: `Could not re-list tools: ${v.reasons.join(" ")}` });
          } else if (v.contentHash === e.contentHash) {
            out.push({ key, kind: "mcp", pinned: e.sha, latest: e.sha, status: "up-to-date", detail: "Tool list and descriptions unchanged." });
          } else {
            out.push({
              key,
              kind: "mcp",
              pinned: e.sha,
              latest: e.sha,
              status: "changed-upstream",
              newVerdict: v.verdict,
              newReasons: v.reasons,
              detail: "The remote server's tools or descriptions changed since install, with no version bump. Re-vetted; review before continuing to use it.",
            });
          }
          continue;
        }
        out.push({
          key,
          kind: "mcp",
          pinned: e.sha,
          latest: v.sha,
          status: "update-available",
          newVerdict: v.verdict,
          newReasons: v.reasons,
          detail: `To upgrade: install_mcp_server with name "${e.source}" and version "${v.sha}".`,
        });
      }
    } catch (err) {
      out.push({ key, kind: e.kind, pinned: e.sha, status: "error", detail: (err as Error).message });
    }
  }
  return out;
}

async function localFileHashes(dir: string): Promise<Map<string, string>> {
  const { readdir, readFile } = await import("node:fs/promises");
  const m = new Map<string, string>();
  async function walk(d: string, prefix: string) {
    for (const e of await readdir(d, { withFileTypes: true })) {
      const rel = prefix ? `${prefix}/${e.name}` : e.name;
      if (e.isDirectory()) await walk(join(d, e.name), rel);
      else if (e.isFile()) m.set(rel, (await readFile(join(d, e.name))).toString("base64"));
    }
  }
  await walk(dir, "");
  return m;
}

function diff(a: Map<string, string>, b: Map<string, string>) {
  const added = [...b.keys()].filter((k) => !a.has(k));
  const removed = [...a.keys()].filter((k) => !b.has(k));
  const changed = [...b.keys()].filter((k) => a.has(k) && a.get(k) !== b.get(k));
  return { added, removed, changed };
}
