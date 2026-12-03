import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, mkdir, readFile, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

// No network and no real `claude` CLI: GitHub is served from `net`, the CLI is `cli.run`.
const { net, cli } = vi.hoisted(() => ({
  net: { blobs: {} as Record<string, string> },
  cli: { calls: [] as string[][], run: (_args: string[]): string => "" },
}));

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
  execFile: (_cmd: string, args: string[], _opts: unknown, cb: (e: unknown, out?: { stdout: string; stderr: string }) => void) => {
    cli.calls.push(args);
    try {
      cb(null, { stdout: cli.run(args), stderr: "" });
    } catch (e) {
      cb(Object.assign(new Error("Command failed"), { stderr: (e as Error).message }));
    }
  },
}));

import { installPlugin, installSkill, marketplaceDir, readLock, uninstall } from "../src/install.js";
import { lockfilePath } from "../src/paths.js";
import { parseSkillRef, refId } from "../src/ref.js";
import { checkUpdates } from "../src/updates.js";
import { parsePluginRef, vetPlugin } from "../src/vetPlugin.js";
import { vetSkill } from "../src/vetSkill.js";

const SHA = "a".repeat(40);
const SHA2 = "b".repeat(40);
const skillMd = (name: string, body: string) => `---\nname: ${name}\ndescription: test skill\n---\n${body}\n`;
const exists = (p: string) => stat(p).then(() => true, () => false);
let project: string;
let home: string;

beforeAll(() => {
  process.env.GITHUB_TOKEN = "test-token"; // keeps githubToken() from shelling out to `gh`
});

beforeEach(async () => {
  process.env.SKILLSCOUT_CACHE_DIR = await mkdtemp(join(tmpdir(), "skillscout-021-cache-"));
  home = process.env.CLAUDE_CONFIG_DIR = await mkdtemp(join(tmpdir(), "skillscout-021-home-"));
  project = await mkdtemp(join(tmpdir(), "skillscout-021-proj-"));
  net.blobs = {};
  cli.calls = [];
  cli.run = () => "";
});

const opts = (extra: object = {}) => ({ scope: "project" as const, projectDir: project, acknowledgeRisk: true, ...extra });

describe("A: skills with the same basename in one repo", () => {
  it("gives explicit paths distinct ids and keeps skills.sh ids", () => {
    expect(refId(parseSkillRef("o/r:a/foo"))).not.toBe(refId(parseSkillRef("o/r:b/foo")));
    expect(refId(parseSkillRef("o/r/foo"))).toBe("o/r/foo");
    // An id is itself a ref that parses back to the same id (check_updates builds refs this way).
    expect(refId(parseSkillRef(refId(parseSkillRef("o/r:a/foo"))))).toBe("o/r:a/foo");
    expect(refId({ owner: "o", repo: "r", skill: "foo", path: "a/foo" })).toBe("o/r:a/foo");
  });

  it("installs the path that was asked for, even after its namesake was vetted", async () => {
    net.blobs = { "a/foo/SKILL.md": skillMd("foo", "from a"), "b/foo/SKILL.md": skillMd("foo", "from b") };
    await vetSkill(parseSkillRef(`o/r:a/foo@${SHA}`));
    await vetSkill(parseSkillRef(`o/r:b/foo@${SHA}`));
    const r = await installSkill("o/r:a/foo", SHA, opts());
    expect(await readFile(join(r.installed, "SKILL.md"), "utf8")).toContain("from a");
    expect((await readLock("project", project)).entries["skill:foo"]!.path).toBe("a/foo");
  });

  it("still installs from a skills.sh id", async () => {
    net.blobs = { "skills/bar/SKILL.md": skillMd("bar", "hello") };
    await vetSkill(parseSkillRef(`o/r/bar@${SHA}`));
    const r = await installSkill("o/r/bar", SHA, opts());
    expect(await readFile(join(r.installed, "SKILL.md"), "utf8")).toContain("hello");
  });
});

describe("B: re-installing over a managed skill", () => {
  beforeEach(async () => {
    net.blobs = { "a/foo/SKILL.md": skillMd("foo", "from a"), "b/foo/SKILL.md": skillMd("foo", "from b") };
    await vetSkill(parseSkillRef(`o/r:a/foo@${SHA}`));
    await vetSkill(parseSkillRef(`o/r:b/foo@${SHA}`));
    await installSkill("o/r:a/foo", SHA, opts());
  });
  const file = () => join(project, ".claude", "skills", "foo", "SKILL.md");

  it("re-installs an untouched skill", async () => {
    await expect(installSkill("o/r:a/foo", SHA, opts())).resolves.toMatchObject({ name: "foo" });
  });

  it("refuses to overwrite local edits without overwrite", async () => {
    await writeFile(file(), "my edits");
    await expect(installSkill("o/r:a/foo", SHA, opts())).rejects.toThrow(/modified after install/);
    expect(await readFile(file(), "utf8")).toBe("my edits");
    await installSkill("o/r:a/foo", SHA, opts({ overwrite: true }));
    expect(await readFile(file(), "utf8")).toContain("from a");
  });

  it("refuses to replace a skill from a different source or path without overwrite", async () => {
    await expect(installSkill("o/r:b/foo", SHA, opts())).rejects.toThrow(/different skill \(o\/r:a\/foo\)/);
    expect(await readFile(file(), "utf8")).toContain("from a");
    await installSkill("o/r:b/foo", SHA, opts({ overwrite: true }));
    expect(await readFile(file(), "utf8")).toContain("from b");
    expect((await readLock("project", project)).entries["skill:foo"]!.path).toBe("b/foo");
  });
});

describe("C: plugin state", () => {
  const copy = () => join(marketplaceDir(), "plugins", "demo");
  const setPlugin = (body: string) => {
    net.blobs = { "p/.claude-plugin/plugin.json": JSON.stringify({ name: "demo", description: "d" }), "p/commands/x.md": body };
  };
  const vet = (sha = SHA) => vetPlugin(parsePluginRef(`o/r:p@${sha}`));
  const failOn = (verb: string, msg: string) => (args: string[]) => {
    if (args[1] === verb) throw new Error(msg);
    return "";
  };

  beforeEach(async () => {
    setPlugin("v1");
    await vet();
  });

  it("removes the copy it wrote when the CLI install fails, so a retry works", async () => {
    cli.run = failOn("install", "boom");
    await expect(installPlugin("o/r:p", SHA, opts())).rejects.toThrow(/boom/);
    expect(await exists(copy())).toBe(false);
    expect(await readFile(join(marketplaceDir(), ".claude-plugin", "marketplace.json"), "utf8")).not.toContain("demo");
    expect((await readLock("project", project)).entries).toEqual({});

    cli.run = () => "";
    await installPlugin("o/r:p", SHA, opts());
    expect(await readFile(join(copy(), "commands", "x.md"), "utf8")).toBe("v1");
    expect((await readLock("project", project)).entries["plugin:demo"]).toBeDefined();
  });

  it("uninstalls when Claude Code no longer has the plugin; other CLI failures need force", async () => {
    await installPlugin("o/r:p", SHA, opts());
    cli.run = failOn("uninstall", "permission denied");
    await expect(uninstall("plugin", "demo", opts())).rejects.toThrow(/permission denied.*force=true/s);
    expect((await readLock("project", project)).entries["plugin:demo"]).toBeDefined();

    cli.run = failOn("uninstall", '✘ Failed to uninstall plugin "demo@skillscout": Plugin "demo@skillscout" not found in installed plugins');
    await uninstall("plugin", "demo", opts());
    expect((await readLock("project", project)).entries).toEqual({});
    expect(await exists(copy())).toBe(false);

    await installPlugin("o/r:p", SHA, opts());
    cli.run = failOn("uninstall", "permission denied");
    await uninstall("plugin", "demo", opts({ force: true }));
    expect((await readLock("project", project)).entries).toEqual({});
  });

  it("shares one copy between projects and scopes, and keeps it while any of them pins it", async () => {
    const other = await mkdtemp(join(tmpdir(), "skillscout-021-proj2-"));
    await installPlugin("o/r:p", SHA, opts());
    await installPlugin("o/r:p", SHA, opts({ projectDir: other })); // same bytes: allowed
    await installPlugin("o/r:p", SHA, opts({ scope: "user" }));

    const first = await uninstall("plugin", "demo", opts());
    expect(first.note).toContain(lockfilePath("project", other));
    expect(await exists(copy())).toBe(true);
    await uninstall("plugin", "demo", opts({ scope: "user" }));
    expect(await exists(copy())).toBe(true);
    const last = await uninstall("plugin", "demo", opts({ projectDir: other }));
    expect(last.note).toBeUndefined();
    expect(await exists(copy())).toBe(false);
  });

  it("refuses a different version while another project pins the copy, and allows an upgrade when none does", async () => {
    const other = await mkdtemp(join(tmpdir(), "skillscout-021-proj2-"));
    await installPlugin("o/r:p", SHA, opts());
    setPlugin("v2");
    await vet(SHA2);
    await expect(installPlugin("o/r:p", SHA2, opts({ projectDir: other }))).rejects.toThrow(/different version/);
    await expect(installPlugin("o/r:p", SHA2, opts({ overwrite: true, projectDir: other }))).rejects.toThrow(/different version/);
    expect(await readFile(join(copy(), "commands", "x.md"), "utf8")).toBe("v1");

    await installPlugin("o/r:p", SHA2, opts()); // the only pinner upgrades
    expect(await readFile(join(copy(), "commands", "x.md"), "utf8")).toBe("v2");
    expect((await readLock("project", project)).entries["plugin:demo"]!.sha).toBe(SHA2);
  });

  it("does not overwrite an unrecorded copy with different content without overwrite", async () => {
    await mkdir(join(copy(), "commands"), { recursive: true });
    await writeFile(join(copy(), "commands", "x.md"), "left over");
    await expect(installPlugin("o/r:p", SHA, opts())).rejects.toThrow(/no lockfile skillscout knows of/);
    expect(await readFile(join(copy(), "commands", "x.md"), "utf8")).toBe("left over");
    await installPlugin("o/r:p", SHA, opts({ overwrite: true }));
    expect(await readFile(join(copy(), "commands", "x.md"), "utf8")).toBe("v1");
  });

  it("keeps the copy when a lockfile that pinned it can no longer be read", async () => {
    const other = await mkdtemp(join(tmpdir(), "skillscout-021-proj2-"));
    await installPlugin("o/r:p", SHA, opts());
    await installPlugin("o/r:p", SHA, opts({ projectDir: other }));
    await writeFile(lockfilePath("project", other), "{ broken");
    await uninstall("plugin", "demo", opts());
    expect(await exists(copy())).toBe(true);
  });
});

describe("D: a damaged lockfile is not treated as empty", () => {
  const lockPath = () => lockfilePath("project", project);
  const write = async (text: string) => {
    await mkdir(join(project, ".claude"), { recursive: true });
    await writeFile(lockPath(), text);
  };

  it("returns an empty lock only when the file is missing", async () => {
    expect(await readLock("project", project)).toEqual({ version: 1, entries: {} });
  });

  it.each([
    ["invalid JSON", '{ "version": 1, "entries": {', /not valid JSON/],
    ["an unknown version", '{ "version": 2, "entries": {} }', /version 1/],
    ["no entries", '{ "version": 1 }', /version 1/],
    ["null", "null", /version 1/],
  ])("throws on %s", async (_n, text, msg) => {
    await write(text);
    await expect(readLock("project", project)).rejects.toThrow(msg);
  });

  it("makes install, uninstall and check_updates fail without rewriting the file", async () => {
    net.blobs = { "a/foo/SKILL.md": skillMd("foo", "from a") };
    await vetSkill(parseSkillRef(`o/r:a/foo@${SHA}`));
    const broken = '{ "version": 1, "entries": { "skill:keep": ';
    await write(broken);
    await expect(installSkill("o/r:a/foo", SHA, opts())).rejects.toThrow(/not valid JSON/);
    await expect(uninstall("skill", "keep", opts())).rejects.toThrow(/not valid JSON/);
    await expect(checkUpdates(project, "project")).rejects.toThrow(/not valid JSON/);
    expect(await readFile(lockPath(), "utf8")).toBe(broken);
    expect(await exists(join(project, ".claude", "skills", "foo"))).toBe(false);
  });
});
