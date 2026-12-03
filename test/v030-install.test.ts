import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

// No network and no real `claude` CLI: GitHub is served from `net`, the CLI always succeeds.
const { net } = vi.hoisted(() => ({ net: { blobs: {} as Record<string, string> } }));

vi.mock("../src/sources/http.js", () => {
  class HttpError extends Error {
    constructor(
      public status: number,
      public url: string,
      message: string,
    ) {
      super(message);
    }
  }
  return {
    HttpError,
    getJson: async (url: string) => {
      if (/\/git\/trees\//.test(url)) {
        return { truncated: false, tree: Object.entries(net.blobs).map(([path, b]) => ({ path, mode: "100644", type: "blob", size: b.length })) };
      }
      if (/api\.github\.com\/repos\/[^/]+\/[^/]+$/.test(url)) {
        return { stargazers_count: 100, forks_count: 1, created_at: "2020-01-01T00:00:00Z", pushed_at: "2026-01-01T00:00:00Z", archived: false, license: { spdx_id: "MIT" }, owner: { type: "User" } };
      }
      throw new HttpError(404, url, "not found (test stub)");
    },
    getBytes: async (url: string) => {
      const m = url.match(/raw\.githubusercontent\.com\/[^/]+\/[^/]+\/[0-9a-f]{40}\/(.+)$/);
      const body = m ? net.blobs[decodeURIComponent(m[1]!)] : undefined;
      if (body === undefined) throw new HttpError(404, url, "not found (test stub)");
      return Buffer.from(body);
    },
  };
});

vi.mock("../src/scan/llm.js", () => ({ llmReview: async () => ({ status: "skipped", reason: "no key" }) }));

vi.mock("node:child_process", () => ({
  execFile: (_cmd: string, _args: string[], _opts: unknown, cb: (e: unknown, out?: { stdout: string; stderr: string }) => void) => cb(null, { stdout: "", stderr: "" }),
}));

import { installMcp, installPlugin, installSkill, marketplaceDir, readLock, uninstall } from "../src/install.js";
import { writeAtomic } from "../src/mcpConfig.js";
import { lockfilePath } from "../src/paths.js";
import { parseSkillRef } from "../src/ref.js";
import type { Verdict, VetResult } from "../src/types.js";
import { saveVet } from "../src/vetCache.js";
import { parsePluginRef, vetPlugin } from "../src/vetPlugin.js";
import { vetSkill } from "../src/vetSkill.js";

const SHA = "a".repeat(40);
const skillMd = (name: string) => `---\nname: ${name}\ndescription: test skill\n---\nbody of ${name}\n`;
let project: string;

beforeAll(() => {
  process.env.GITHUB_TOKEN = "test-token"; // keeps githubToken() from shelling out to `gh`
});

beforeEach(async () => {
  process.env.SKILLSCOUT_CACHE_DIR = await mkdtemp(join(tmpdir(), "skillscout-030-cache-"));
  process.env.CLAUDE_CONFIG_DIR = await mkdtemp(join(tmpdir(), "skillscout-030-home-"));
  project = await mkdtemp(join(tmpdir(), "skillscout-030-proj-"));
  net.blobs = {};
});

const opts = (extra: object = {}) => ({ scope: "project" as const, projectDir: project, ...extra });

/** Vet skill `name` (served from skills/<name>) and store the result with the given verdict. */
async function vetAs(name: string, verdict: Verdict): Promise<VetResult> {
  net.blobs[`skills/${name}/SKILL.md`] = skillMd(name);
  const v = { ...(await vetSkill(parseSkillRef(`o/r/${name}@${SHA}`))).result, verdict };
  await saveVet(v);
  return v;
}

/** A vetted MCP server, written straight to the vet cache (no registry involved). */
async function vetMcpAs(name: string, verdict: Verdict, base: VetResult): Promise<void> {
  await saveVet({
    ...base,
    kind: "mcp",
    id: `io.test/${name}`,
    source: `io.test/${name}`,
    sha: "1.0.0",
    verdict,
    mcpInstall: { serverName: name, config: { command: "npx", args: ["-y", `${name}@1.0.0`] }, requiredEnv: [] },
  });
}

describe("parallel installs", () => {
  it("keeps every lockfile entry and every .mcp.json entry", async () => {
    const base = await vetAs("one", "allow");
    await vetAs("two", "allow");
    await vetAs("three", "allow");
    await vetMcpAs("srv-a", "allow", base);
    await vetMcpAs("srv-b", "allow", base);
    net.blobs["p/.claude-plugin/plugin.json"] = JSON.stringify({ name: "demo", description: "d" });
    await saveVet({ ...(await vetPlugin(parsePluginRef(`o/r:p@${SHA}`))), verdict: "allow" });

    await Promise.all([
      installSkill("o/r/one", SHA, opts()),
      installMcp("io.test/srv-a", "1.0.0", opts()),
      installSkill("o/r/two", SHA, opts()),
      installPlugin("o/r:p", SHA, opts()),
      installMcp("io.test/srv-b", "1.0.0", opts()),
      installSkill("o/r/three", SHA, opts()),
    ]);
    expect(Object.keys((await readLock("project", project)).entries)).toEqual(["mcp:srv-a", "mcp:srv-b", "plugin:demo", "skill:one", "skill:three", "skill:two"]);
    expect(Object.keys(JSON.parse(await readFile(join(project, ".mcp.json"), "utf8")).mcpServers)).toEqual(["srv-a", "srv-b"]);

    await Promise.all([uninstall("skill", "one", opts()), uninstall("mcp", "srv-a", opts()), uninstall("skill", "two", opts())]);
    expect(Object.keys((await readLock("project", project)).entries)).toEqual(["mcp:srv-b", "plugin:demo", "skill:three"]);
  });

  it("a failed install does not stall the ones queued behind it", async () => {
    await vetAs("one", "allow");
    const [bad, good] = await Promise.allSettled([installSkill("o/r/missing", SHA, opts()), installSkill("o/r/one", SHA, opts())]);
    expect(bad.status).toBe("rejected");
    expect(good.status).toBe("fulfilled");
  });
});

describe("atomic writes", () => {
  it("writeAtomic replaces the file and leaves no temp file, also under concurrent writers", async () => {
    const file = join(project, "sub", "x.json");
    await Promise.all(["1", "2", "3", "4"].map((t) => writeAtomic(file, t)));
    expect(await readFile(file, "utf8")).toMatch(/^[1-4]$/);
    expect(await readdir(dirname(file))).toEqual(["x.json"]);
  });

  it("the lockfile, refs.json and marketplace.json leave no temp files behind", async () => {
    net.blobs["p/.claude-plugin/plugin.json"] = JSON.stringify({ name: "demo", description: "d" });
    await saveVet({ ...(await vetPlugin(parsePluginRef(`o/r:p@${SHA}`))), verdict: "allow" });
    await installPlugin("o/r:p", SHA, opts());
    const names = [...(await readdir(join(project, ".claude"))), ...(await readdir(marketplaceDir())), ...(await readdir(join(marketplaceDir(), ".claude-plugin")))];
    expect(names.filter((n) => n.includes("skillscout-tmp"))).toEqual([]);
    expect(JSON.parse(await readFile(join(marketplaceDir(), "refs.json"), "utf8"))).toEqual({ demo: [lockfilePath("project", project)] });
  });
});

describe("a skill on disk with no lock entry", () => {
  const lockPath = () => lockfilePath("project", project);

  it("is adopted when its content is exactly what was vetted (install stopped before the lockfile write)", async () => {
    await vetAs("one", "allow");
    await installSkill("o/r/one", SHA, opts());
    await rm(lockPath());
    await installSkill("o/r/one", SHA, opts());
    expect((await readLock("project", project)).entries["skill:one"]).toMatchObject({ sha: SHA });
  });

  it("is still refused when its content differs, with or without overwrite", async () => {
    await vetAs("one", "allow");
    const file = join(project, ".claude", "skills", "one", "SKILL.md");
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, "someone else's skill");
    await expect(installSkill("o/r/one", SHA, opts())).rejects.toThrow(/not managed by skillscout/);
    await expect(installSkill("o/r/one", SHA, opts({ overwrite: true, force: true }))).rejects.toThrow(/not managed by skillscout/);
    expect(await readFile(file, "utf8")).toBe("someone else's skill");
  });
});

describe("force, acknowledge_risk and overwrite each do one thing", () => {
  it("review needs acknowledge_risk; force and overwrite do not stand in for it", async () => {
    await vetAs("one", "review");
    await expect(installSkill("o/r/one", SHA, opts({ force: true, overwrite: true }))).rejects.toThrow(/needs review/);
    await installSkill("o/r/one", SHA, opts({ acknowledgeRisk: true }));
    const entry = (await readLock("project", project)).entries["skill:one"]!;
    expect(entry.verdict).toBe("review");
    expect(entry).not.toHaveProperty("forced");
    expect(entry).not.toHaveProperty("acknowledgedRisk");
  });

  it("block needs force; acknowledge_risk and overwrite do not stand in for it; the entry records forced", async () => {
    const base = await vetAs("one", "block");
    await expect(installSkill("o/r/one", SHA, opts({ acknowledgeRisk: true, overwrite: true }))).rejects.toThrow(/verdict is BLOCK/);
    await installSkill("o/r/one", SHA, opts({ force: true }));
    expect((await readLock("project", project)).entries["skill:one"]).toMatchObject({ verdict: "block", forced: true });

    await vetMcpAs("srv", "block", base);
    await expect(installMcp("io.test/srv", "1.0.0", opts({ acknowledgeRisk: true }))).rejects.toThrow(/verdict is BLOCK/);
    await installMcp("io.test/srv", "1.0.0", opts({ force: true }));
    expect((await readLock("project", project)).entries["mcp:srv"]).toMatchObject({ forced: true });
  });

  it("force does not overwrite local edits; overwrite does not waive a block", async () => {
    await vetAs("one", "block");
    await installSkill("o/r/one", SHA, opts({ force: true }));
    const file = join(project, ".claude", "skills", "one", "SKILL.md");
    await writeFile(file, "my edits");
    await expect(installSkill("o/r/one", SHA, opts({ force: true }))).rejects.toThrow(/modified after install.*overwrite=true/);
    await expect(installSkill("o/r/one", SHA, opts({ overwrite: true }))).rejects.toThrow(/verdict is BLOCK/);
    expect(await readFile(file, "utf8")).toBe("my edits");
    await installSkill("o/r/one", SHA, opts({ force: true, overwrite: true }));
    expect(await readFile(file, "utf8")).toContain("body of one");
  });

  it("keeps working with a pre-0.3.0 lockfile that has acknowledgedRisk", async () => {
    await vetAs("one", "allow");
    await vetAs("two", "allow");
    await installSkill("o/r/one", SHA, opts());
    const p = lockfilePath("project", project);
    const old = JSON.parse(await readFile(p, "utf8"));
    old.entries["skill:one"].acknowledgedRisk = true;
    await writeFile(p, JSON.stringify(old));
    await installSkill("o/r/two", SHA, opts());
    await installSkill("o/r/one", SHA, opts()); // re-install over the old entry
    await uninstall("skill", "two", opts());
    expect(Object.keys((await readLock("project", project)).entries)).toEqual(["skill:one"]);
  });
});

describe("project-scope results say what to commit", () => {
  it("names the lockfile and the installed path; user scope has no such line", async () => {
    const base = await vetAs("one", "allow");
    await vetMcpAs("srv", "allow", base);
    const lock = lockfilePath("project", project);
    const s = await installSkill("o/r/one", SHA, opts());
    expect(s).toMatchObject({ next: `Commit ${lock} and ${s.installed} so teammates get the same pinned content.` });
    const m = await installMcp("io.test/srv", "1.0.0", opts());
    expect(m).toMatchObject({ next: `Commit ${lock} and ${join(project, ".mcp.json")} so teammates get the same pinned content.` });
    expect(await installSkill("o/r/one", SHA, opts({ scope: "user" }))).not.toHaveProperty("next");
  });
});
