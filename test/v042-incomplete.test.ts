import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { lstat, mkdtemp, mkdir, readdir, readFile, readlink, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path, { join } from "node:path";

// No network and no real `claude` CLI: GitHub is served from `net`; the CLI records its calls and fails when told to.
const { net, cli } = vi.hoisted(() => ({ net: { blobs: {} as Record<string, string> }, cli: { calls: [] as string[][], fail: undefined as string | undefined, missing: false } }));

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
        return { truncated: false, tree: Object.entries(net.blobs).map(([path, b]) => ({ path, mode: path.endsWith(".sh") ? "100755" : "100644", type: "blob", size: b.length })) };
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
  execFile: (_cmd: string, args: string[], _opts: unknown, cb: (e: unknown, out?: { stdout: string; stderr: string }) => void) => {
    cli.calls.push(args);
    if (cli.missing) cb(Object.assign(new Error("spawn claude ENOENT"), { code: "ENOENT" }));
    else if (cli.fail && args.includes(cli.fail)) cb(new Error(`claude ${cli.fail} failed (test stub)`));
    else cb(null, { stdout: "", stderr: "" });
  },
}));

import { incompleteReason, LIMITS, selectWithinLimits } from "../src/fetchSkill.js";
import { installPlugin, installSkill, userConfirm, type Ask } from "../src/install.js";
import { parseSkillRef } from "../src/ref.js";
import { decide } from "../src/verdict.js";
import { parsePluginRef, vetPlugin } from "../src/vetPlugin.js";
import { vetSkill } from "../src/vetSkill.js";

// The bug this covers: a skill whose assets/ folder held more files than the count limit was fetched
// in alphabetical order, so assets/ filled the limit and SKILL.md, scripts/ and references/ were dropped.
// The vet said "review" and install copied only the assets, leaving a "skill" with no SKILL.md.

const SHA = "a".repeat(40);
const SKILL = "---\nname: logos\ndescription: test skill\n---\nUse scripts/run.sh.\n";
let project: string;
const saved = { ...LIMITS };

beforeAll(() => {
  process.env.GITHUB_TOKEN = "test-token";
});

beforeEach(async () => {
  const home = await mkdtemp(join(tmpdir(), "skillscout-042-home-"));
  process.env.HOME = process.env.USERPROFILE = home;
  process.env.CLAUDE_CONFIG_DIR = join(home, ".claude");
  process.env.SKILLSCOUT_CACHE_DIR = await mkdtemp(join(tmpdir(), "skillscout-042-cache-"));
  project = await mkdtemp(join(tmpdir(), "skillscout-042-proj-"));
  net.blobs = {};
  cli.calls = [];
  Object.assign(LIMITS, saved);
});

function assetHeavySkill(assets: number) {
  net.blobs["skills/logos/SKILL.md"] = SKILL;
  net.blobs["skills/logos/scripts/run.sh"] = "echo hi\n";
  net.blobs["skills/logos/references/guide.md"] = "notes\n";
  for (let i = 0; i < assets; i++) net.blobs[`skills/logos/assets/svg/${String(i).padStart(3, "0")}.svg`] = "<svg/>";
}

const answer = (action: "accept" | "decline"): Ask => async () => ({ action, content: { confirm: action === "accept" } });

describe("which files make the cut", () => {
  it("fetches SKILL.md, manifests and code before docs, and docs before assets", () => {
    LIMITS.maxFiles = 4;
    const items = ["assets/a.svg", "assets/b.png", "SKILL.md", "references/x.md", "scripts/run.py", "data.bin", ".claude-plugin/plugin.json"].map((rel) => ({ rel, size: 1 }));
    const { wanted, skipped } = selectWithinLimits(items);
    expect(wanted.map((w) => w.rel)).toEqual([".claude-plugin/plugin.json", "references/x.md", "scripts/run.py", "SKILL.md"]); // path order, case-insensitive
    expect(skipped.map((s) => s.path)).toEqual(["assets/a.svg", "assets/b.png", "data.bin"]);
  });

  it("counts executable files as code whatever their name", () => {
    LIMITS.maxFiles = 1;
    const { wanted } = selectWithinLimits([{ rel: "README.md", size: 1 }, { rel: "zz-tool", size: 1, executable: true }]);
    expect(wanted.map((w) => w.rel)).toEqual(["zz-tool"]);
  });

  it("reports symlinks as skipped instead of reading them", () => {
    expect(selectWithinLimits([{ rel: "link.md", size: 0, symlink: true }]).skipped).toEqual([{ path: "link.md", reason: "symlink" }]);
  });
});

describe("a skill over the limits", () => {
  it("is blocked as incomplete, still has its SKILL.md and code vetted, and reports the skipped files compactly", async () => {
    LIMITS.maxFiles = 10;
    assetHeavySkill(40);
    const { result } = await vetSkill(parseSkillRef(`o/r/logos@${SHA}`));
    expect(result.verdict).toBe("block");
    expect(result.reasons[0]).toMatch(/^Incomplete: 33 file\(s\).*will not install a partial copy/);
    expect(result.files.map((f) => f.path)).toEqual(expect.arrayContaining(["SKILL.md", "scripts/run.sh", "references/guide.md"]));
    expect(result.staticFindings.filter((f) => f.rule === "not-scanned")).toHaveLength(1);
  });

  it("is never installed, not even with every flag and the user's yes, and nothing is written", async () => {
    LIMITS.maxFiles = 10;
    assetHeavySkill(40);
    await vetSkill(parseSkillRef(`o/r/logos@${SHA}`));
    const asked: unknown[] = [];
    const confirm = userConfirm({ getClientCapabilities: () => ({ elicitation: {} }), elicitInput: async (p: unknown) => (asked.push(p), { action: "accept", content: { confirm: true } }) } as never);
    await expect(
      installSkill("o/r/logos", SHA, { scope: "project", projectDir: project, acknowledgeRisk: true, force: true, overwrite: true, confirm }),
    ).rejects.toThrow(/Refusing to install o\/r:skills\/logos: 33 file\(s\) were not fetched.*force and overwrite do not change this/);
    expect(asked).toHaveLength(0); // refused before the user is asked anything
    await expect(readdir(join(project, ".claude", "skills"))).rejects.toThrow(/ENOENT/);
  });

  it("installs completely when it fits, assets and all", async () => {
    assetHeavySkill(320); // over the old 300-file limit
    const { result } = await vetSkill(parseSkillRef(`o/r/logos@${SHA}`));
    expect(result.skipped).toEqual([]);
    expect(result.reasons.join(" ")).not.toMatch(/Incomplete/);
    await installSkill("o/r/logos", SHA, { scope: "project", projectDir: project, acknowledgeRisk: true, confirm: answer("accept") });
    const dir = join(project, ".claude", "skills", "logos");
    expect(await readFile(join(dir, "SKILL.md"), "utf8")).toBe(SKILL);
    expect(await readdir(join(dir, "assets", "svg"))).toHaveLength(320);
    expect(await readdir(dir)).toEqual(expect.arrayContaining(["SKILL.md", "scripts", "references", "assets"]));
  });
});

describe("a plugin over the limits", () => {
  it("keeps its manifest, hooks and code, is blocked, and is refused at install", async () => {
    LIMITS.maxFiles = 4;
    net.blobs[".claude-plugin/plugin.json"] = JSON.stringify({ name: "p", version: "1.0.0" });
    net.blobs["commands/go.md"] = "Run it.\n";
    for (let i = 0; i < 10; i++) net.blobs[`assets/${i}.png`] = "png";
    const v = await vetPlugin(parsePluginRef(`o/p@${SHA}`));
    expect(v.verdict).toBe("block");
    expect(v.files.map((f) => f.path)).toEqual(expect.arrayContaining([".claude-plugin/plugin.json", "commands/go.md"]));
    await expect(installPlugin("o/p", SHA, { scope: "user", projectDir: project, force: true, acknowledgeRisk: true, confirm: answer("accept") })).rejects.toThrow(/Refusing to install/);
    expect(cli.calls).toEqual([]);
  });
});

describe("the verdict", () => {
  it("an incomplete item is blocked, first reason first, whatever else was found", () => {
    const r = decide({ staticFindings: [], llm: { status: "ok", risk: "safe" } as never, partnerAudits: [], hasCode: false, incomplete: incompleteReason([{ path: "a.svg", reason: "file count limit" }]) });
    expect(r.verdict).toBe("block");
    expect(r.reasons[0]).toMatch(/^Incomplete: 1 file/);
  });
});
