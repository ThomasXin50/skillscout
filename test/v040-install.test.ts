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
    if (cli.missing) cb(Object.assign(new Error("spawn claude ENOENT"), { code: "ENOENT" }));
    else if (cli.fail && args.includes(cli.fail)) cb(new Error(`claude ${cli.fail} failed (test stub)`));
    else cb(null, { stdout: "", stderr: "" });
  },
}));

import { installMcp, installSkill, readLock, uninstall, userConfirm, type Ask } from "../src/install.js";
import { hasMcpServer, mcpConfigFile, setMcpServer, writeAtomic } from "../src/mcpConfig.js";
import { expandHome, isHomeOrRoot, lockfilePath } from "../src/paths.js";
import { parseSkillRef } from "../src/ref.js";
import type { Verdict, VetResult } from "../src/types.js";
import { saveVet } from "../src/vetCache.js";
import { vetSkill } from "../src/vetSkill.js";

const SHA = "a".repeat(40);
const npx = { command: "npx", args: ["-y", "srv@1.0.0"] };
let project: string;
let home: string;

beforeAll(() => {
  process.env.GITHUB_TOKEN = "test-token"; // keeps githubToken() from shelling out to `gh`
});

beforeEach(async () => {
  // Everything "user" lives in a temp home: os.homedir() follows HOME (USERPROFILE on Windows).
  home = await mkdtemp(join(tmpdir(), "skillscout-040-home-"));
  process.env.HOME = process.env.USERPROFILE = home;
  process.env.CLAUDE_CONFIG_DIR = join(home, ".claude");
  process.env.CODEX_HOME = join(home, ".codex");
  process.env.SKILLSCOUT_CACHE_DIR = await mkdtemp(join(tmpdir(), "skillscout-040-cache-"));
  project = await mkdtemp(join(tmpdir(), "skillscout-040-proj-"));
  net.blobs = {};
  cli.calls = [];
  cli.fail = undefined;
  cli.missing = false;
});

const opts = (extra: object = {}) => ({ scope: "project" as const, projectDir: project, ...extra });
const isLink = async (p: string) => (await lstat(p)).isSymbolicLink();

async function vetAs(name: string, verdict: Verdict, reasons?: string[]): Promise<VetResult> {
  net.blobs[`skills/${name}/SKILL.md`] = `---\nname: ${name}\ndescription: test skill\n---\nbody of ${name}\n`;
  const r = (await vetSkill(parseSkillRef(`o/r/${name}@${SHA}`))).result;
  const v = { ...r, verdict, reasons: reasons ?? r.reasons };
  await saveVet(v);
  return v;
}

async function vetMcpAs(name: string, verdict: Verdict, base: VetResult): Promise<void> {
  await saveVet({ ...base, kind: "mcp", id: `io.test/${name}`, source: `io.test/${name}`, sha: "1.0.0", verdict, mcpInstall: { serverName: name, config: npx, requiredEnv: [] } });
}

describe("project scope refuses the home directory and filesystem roots", () => {
  it("stops skill and MCP installs there, and says what to pass instead", async () => {
    const base = await vetAs("one", "allow");
    await vetMcpAs("srv", "allow", base);
    const link = join(project, "link-to-home");
    await symlink(home, link);
    for (const dir of [home, "~", `${home}${path.sep}`, link, path.parse(home).root]) {
      await expect(installSkill("o/r/one", SHA, opts({ projectDir: dir }))).rejects.toThrow(/home directory or a filesystem root.*project_dir.*scope "user"/);
      await expect(installMcp("io.test/srv", "1.0.0", opts({ projectDir: dir }))).rejects.toThrow(/home directory or a filesystem root/);
    }
    expect(await readdir(home)).toEqual([]);
  });

  it("still installs for user scope from there, and for a project below it", async () => {
    await vetAs("one", "allow");
    const user = await installSkill("o/r/one", SHA, opts({ scope: "user", projectDir: home }));
    expect(user.installed).toBe(join(home, ".claude", "skills", "one"));
    await mkdir(join(home, "code", "app"), { recursive: true });
    const proj = await installSkill("o/r/one", SHA, opts({ projectDir: "~/code/app" }));
    expect(proj.installed).toBe(join(home, "code", "app", ".claude", "skills", "one"));
  });

  it("uninstall is not guarded, so an install made there by an older version can be removed", async () => {
    await mkdir(join(home, ".claude"), { recursive: true });
    await writeFile(lockfilePath("project", home), JSON.stringify({ version: 1, entries: { "mcp:srv": { kind: "mcp", source: "io.test/srv", path: "io.test/srv", sha: "1.0.0", contentHash: "x", verdict: "allow", risk: "safe", installedAt: "2026-12-01T00:00:00Z" } } }));
    await writeFile(join(home, ".mcp.json"), JSON.stringify({ mcpServers: { srv: npx } }));
    await uninstall("mcp", "srv", opts({ projectDir: home }));
    expect(await hasMcpServer("project", home, "srv")).toBe(false);
  });

  it("knows Windows homes, drive roots and UNC roots", () => {
    const w = path.win32;
    const winHome = "C:\\Users\\me";
    expect(isHomeOrRoot("C:\\", w, winHome)).toBe(true);
    expect(isHomeOrRoot("D:\\", w, winHome)).toBe(true);
    expect(isHomeOrRoot("c:\\users\\ME\\", w, winHome)).toBe(true); // case-insensitive, trailing separator
    expect(isHomeOrRoot("C:/Users/me", w, winHome)).toBe(true);
    expect(isHomeOrRoot("\\\\server\\share\\", w, winHome)).toBe(true);
    expect(isHomeOrRoot("C:\\Users\\me\\proj", w, winHome)).toBe(false);
    expect(isHomeOrRoot("\\\\server\\share\\proj", w, winHome)).toBe(false);
    expect(isHomeOrRoot("/", path.posix, "/home/me")).toBe(true);
    expect(isHomeOrRoot("/home/me/", path.posix, "/home/me")).toBe(true);
    expect(isHomeOrRoot("/home/Me", path.posix, "/home/me")).toBe(false);
  });

  it("expands a leading ~ with either separator, and nothing else", () => {
    const w = path.win32;
    expect(expandHome("~", w, "C:\\Users\\me")).toBe("C:\\Users\\me");
    expect(expandHome("~\\proj", w, "C:\\Users\\me")).toBe("C:\\Users\\me\\proj");
    expect(expandHome("~/proj/app", w, "C:\\Users\\me")).toBe("C:\\Users\\me\\proj\\app");
    expect(expandHome("D:\\work\\~\\x", w, "C:\\Users\\me")).toBe("D:\\work\\~\\x");
    expect(expandHome("~/proj", path.posix, "/home/me")).toBe("/home/me/proj");
    expect(expandHome("/srv/~me", path.posix, "/home/me")).toBe("/srv/~me");
    expect(expandHome("/srv/~other/x", path.posix, "/home/me")).toBe("/srv/~other/x");
  });
});

describe("skill directory names that Windows cannot create", () => {
  it("refuses device names", async () => {
    for (const name of ["nul", "COM1"]) {
      await vetAs(name, "allow");
      await expect(installSkill(`o/r/${name}`, SHA, opts())).rejects.toThrow(/Unsafe skill directory name/);
    }
    await vetAs("console", "allow"); // only the exact device names
    await installSkill("o/r/console", SHA, opts());
  });
});

describe("uninstalling an MCP server whose config entry is already gone", () => {
  it("project .mcp.json: drops the lockfile entry and says so, without creating the file", async () => {
    const base = await vetAs("one", "allow");
    await vetMcpAs("srv", "allow", base);
    await vetMcpAs("other", "allow", base);
    await installMcp("io.test/srv", "1.0.0", opts());
    await installMcp("io.test/other", "1.0.0", opts());
    const file = join(project, ".mcp.json");
    await writeFile(file, JSON.stringify({ mcpServers: { other: npx } }));
    const r = await uninstall("mcp", "srv", opts());
    expect(r).toMatchObject({ key: "mcp:srv", removed: file });
    expect(r.note).toMatch(/already gone/);
    expect(JSON.parse(await readFile(file, "utf8"))).toEqual({ mcpServers: { other: npx } });

    await rm(file);
    expect((await uninstall("mcp", "other", opts())).note).toMatch(/already gone/);
    expect((await readLock("project", project)).entries).toEqual({});
    expect(await readdir(project)).not.toContain(".mcp.json");
  });

  it("Claude Code user scope: does not call a `claude mcp remove` that would fail", async () => {
    const base = await vetAs("one", "allow");
    await vetMcpAs("srv", "allow", base);
    await installMcp("io.test/srv", "1.0.0", opts({ scope: "user" })); // the stub CLI writes nothing, as if the user removed it since
    cli.calls = [];
    cli.fail = "remove";
    expect((await uninstall("mcp", "srv", opts({ scope: "user" }))).note).toMatch(/already gone/);
    expect(cli.calls).toEqual([]);
    expect((await readLock("user", project)).entries).toEqual({});
  });

  it("Codex and Cursor too", async () => {
    const base = await vetAs("one", "allow");
    await vetMcpAs("srv", "allow", base);
    for (const client of ["codex", "cursor"] as const) {
      await installMcp("io.test/srv", "1.0.0", opts({ client }));
      const file = mcpConfigFile("project", project, client);
      await writeFile(file, client === "codex" ? 'model = "x"\n' : "{}");
      expect((await uninstall("mcp", "srv", opts({ client }))).note).toMatch(/already gone/);
      expect(await readFile(file, "utf8")).toBe(client === "codex" ? 'model = "x"\n' : "{}");
      expect((await readLock("project", project, client)).entries).toEqual({});
    }
  });

  it("a config that cannot be parsed is an error, and the lockfile entry stays", async () => {
    const base = await vetAs("one", "allow");
    await vetMcpAs("srv", "allow", base);
    await installMcp("io.test/srv", "1.0.0", opts());
    await writeFile(join(project, ".mcp.json"), "{ not json");
    await expect(uninstall("mcp", "srv", opts())).rejects.toThrow(/as JSON/);
    expect(Object.keys((await readLock("project", project)).entries)).toEqual(["mcp:srv"]);
  });

  it("an entry that is still there is removed as before, with no note", async () => {
    const base = await vetAs("one", "allow");
    await vetMcpAs("srv", "allow", base);
    await installMcp("io.test/srv", "1.0.0", opts());
    expect(await uninstall("mcp", "srv", opts())).not.toHaveProperty("note");
    expect(await hasMcpServer("project", project, "srv")).toBe(false);
  });
});

describe("symlinked config files", () => {
  it("writeAtomic writes the link's target and keeps the link; the backup stays beside the link", async () => {
    const dotfiles = await mkdtemp(join(tmpdir(), "skillscout-040-dotfiles-"));
    await writeFile(join(dotfiles, "config.json"), "old");
    const link = join(project, "config.json");
    await symlink(join(dotfiles, "config.json"), link);
    await writeAtomic(link, "new", true);
    expect(await isLink(link)).toBe(true);
    expect(await readFile(join(dotfiles, "config.json"), "utf8")).toBe("new");
    expect(await readFile(`${link}.skillscout.bak`, "utf8")).toBe("old");
    expect(await readdir(dotfiles)).toEqual(["config.json"]); // no temp file, no backup in the dotfiles repo
  });

  it("follows a relative link, and one whose target does not exist yet", async () => {
    await mkdir(join(project, "dotfiles"));
    await symlink(join("dotfiles", "a.json"), join(project, "a.json"));
    await writeAtomic(join(project, "a.json"), "first");
    await writeAtomic(join(project, "a.json"), "second");
    expect(await readlink(join(project, "a.json"))).toBe(join("dotfiles", "a.json"));
    expect(await readFile(join(project, "dotfiles", "a.json"), "utf8")).toBe("second");
  });

  it("user-scope Cursor and Codex configs linked into a dotfiles repo stay links", async () => {
    const dotfiles = await mkdtemp(join(tmpdir(), "skillscout-040-dotfiles-"));
    await writeFile(join(dotfiles, "mcp.json"), JSON.stringify({ mcpServers: { theirs: { command: "x" } } }));
    await writeFile(join(dotfiles, "config.toml"), 'model = "x"\n');
    await mkdir(join(home, ".cursor"));
    await mkdir(join(home, ".codex"));
    await symlink(join(dotfiles, "mcp.json"), join(home, ".cursor", "mcp.json"));
    await symlink(join(dotfiles, "config.toml"), join(home, ".codex", "config.toml"));

    await setMcpServer("user", project, "ours", npx, "cursor");
    await setMcpServer("user", project, "ours", npx, "codex");
    expect(await isLink(join(home, ".cursor", "mcp.json"))).toBe(true);
    expect(await isLink(join(home, ".codex", "config.toml"))).toBe(true);
    expect(Object.keys(JSON.parse(await readFile(join(dotfiles, "mcp.json"), "utf8")).mcpServers)).toEqual(["theirs", "ours"]);
    expect(await readFile(join(dotfiles, "config.toml"), "utf8")).toContain("[mcp_servers.ours]");
    expect(await readFile(join(home, ".codex", "config.toml.skillscout.bak"), "utf8")).toBe('model = "x"\n');
    expect((await readdir(join(home, ".cursor"))).sort()).toEqual(["mcp.json", "mcp.json.skillscout.bak"]);
    expect((await readdir(dotfiles)).sort()).toEqual(["config.toml", "mcp.json"]);
  });

  it("Claude Code's ~/.claude.json, edited directly when the CLI is missing, stays a link", async () => {
    const dotfiles = await mkdtemp(join(tmpdir(), "skillscout-040-dotfiles-"));
    await writeFile(join(dotfiles, "claude.json"), JSON.stringify({ theme: "dark" }));
    await mkdir(join(home, ".claude"));
    const file = join(home, ".claude", ".claude.json"); // $CLAUDE_CONFIG_DIR/.claude.json
    await symlink(join(dotfiles, "claude.json"), file);
    cli.missing = true;
    await setMcpServer("user", project, "ours", npx);
    expect(await isLink(file)).toBe(true);
    expect(JSON.parse(await readFile(join(dotfiles, "claude.json"), "utf8"))).toEqual({ theme: "dark", mcpServers: { ours: npx } });
    expect(JSON.parse(await readFile(`${file}.skillscout.bak`, "utf8"))).toEqual({ theme: "dark" });
  });

  it("project-scope config files get no backup (they are in git)", async () => {
    for (const client of ["claude", "codex", "cursor"] as const) {
      const file = mcpConfigFile("project", project, client);
      await mkdir(path.dirname(file), { recursive: true });
      await writeFile(file, client === "codex" ? 'model = "x"\n' : JSON.stringify({ mcpServers: {} }));
      await setMcpServer("project", project, "ours", npx, client);
      expect(await hasMcpServer("project", project, "ours", client)).toBe(true);
      expect((await readdir(path.dirname(file))).filter((f) => f.includes("skillscout.bak"))).toEqual([]);
    }
  });
});

describe("asking the user directly (MCP elicitation)", () => {
  type Reply = { action: "accept" | "decline" | "cancel"; content?: Record<string, unknown> };
  /** Stands in for server.server: records what the user would be shown and answers with `reply`. */
  function fakeServer(capabilities: object | undefined, reply: Reply | Error = { action: "accept", content: { confirm: true } }) {
    const asked: { message: string; requestedSchema: { properties: Record<string, { type: string }>; required?: string[] } }[] = [];
    const srv = {
      getClientCapabilities: () => capabilities,
      elicitInput: async (params: (typeof asked)[number]) => {
        asked.push(params);
        if (reply instanceof Error) throw reply;
        return reply;
      },
    };
    const delegated = vi.fn();
    return { asked, delegated, confirm: userConfirm(srv as unknown as Parameters<typeof userConfirm>[0], delegated) };
  }
  const FORM = { elicitation: { form: {} } };
  const ask: Ask = { item: "o/r/one", verdict: "review", reasons: ["first", "second", "third", "fourth"], action: "install an item that needs review" };

  it("is off unless the client supports form elicitation", () => {
    expect(fakeServer(undefined).confirm).toBeUndefined();
    expect(fakeServer({}).confirm).toBeUndefined();
    expect(fakeServer({ elicitation: { url: {} } }).confirm).toBeUndefined();
    expect(fakeServer(FORM).confirm).toBeTypeOf("function");
  });

  it("shows the item, the verdict and the top three reasons, and asks for one boolean", async () => {
    const f = fakeServer(FORM);
    expect(await f.confirm!(ask)).toBe(true);
    expect(f.asked).toHaveLength(1);
    expect(f.asked[0]!.message).toBe("skillscout: install an item that needs review?\nItem: o/r/one\nVerdict: review\n- first\n- second\n- third");
    expect(f.asked[0]!.requestedSchema.properties).toEqual({ confirm: { type: "boolean", title: "Yes, go ahead", default: false } });
    expect(f.asked[0]!.requestedSchema.required).toEqual(["confirm"]);
  });

  it("only an accepted form with the box ticked is a yes", async () => {
    expect(await fakeServer(FORM, { action: "accept", content: { confirm: false } }).confirm!(ask)).toBe(false);
    expect(await fakeServer(FORM, { action: "accept" }).confirm!(ask)).toBe(false);
    expect(await fakeServer(FORM, { action: "accept", content: { confirm: "true" } }).confirm!(ask)).toBe(false);
    expect(await fakeServer(FORM, { action: "decline" }).confirm!(ask)).toBe(false);
    await expect(fakeServer(FORM, { action: "cancel", content: { confirm: true } }).confirm!(ask)).rejects.toThrow(/Could not ask/);
  });

  it("a form that cannot be shown (timeout, client error) stops the install", async () => {
    await vetAs("one", "review");
    const f = fakeServer(FORM, new Error("Request timed out"));
    await expect(installSkill("o/r/one", SHA, opts({ acknowledgeRisk: true, confirm: f.confirm }))).rejects.toThrow(/Could not ask the user to confirm \(Request timed out\)/);
    expect((await readLock("project", project)).entries).toEqual({});
  });

  it("review: the user's yes installs without acknowledge_risk; their no stops it even with the flag", async () => {
    await vetAs("one", "review", ["Reads environment variables."]);
    const no = fakeServer(FORM, { action: "decline" });
    await expect(installSkill("o/r/one", SHA, opts({ acknowledgeRisk: true, confirm: no.confirm }))).rejects.toThrow(/user declined.*do not retry/);
    const cancel = fakeServer(FORM, { action: "cancel" });
    await expect(installSkill("o/r/one", SHA, opts({ acknowledgeRisk: true, force: true, overwrite: true, confirm: cancel.confirm }))).rejects.toThrow(/Could not ask the user.*not a no/);
    expect((await readLock("project", project)).entries).toEqual({});
    expect(await readdir(project)).toEqual([]);

    const yes = fakeServer(FORM);
    await installSkill("o/r/one", SHA, opts({ confirm: yes.confirm }));
    expect(yes.asked[0]!.message).toContain("Verdict: review\n- Reads environment variables.");
    expect((await readLock("project", project)).entries["skill:one"]).toMatchObject({ verdict: "review" });
  });

  it("offers to let the agent approve only on review items, and only with a yes", async () => {
    await vetAs("one", "review");
    const both = { confirm: true, delegate: true };
    const yes = fakeServer(FORM, { action: "accept", content: both });
    await installSkill("o/r/one", SHA, opts({ confirm: yes.confirm }));
    expect(yes.asked[0]!.requestedSchema.properties).toHaveProperty("delegate.default", false);
    expect(yes.asked[0]!.requestedSchema.required).toEqual(["confirm"]);
    expect(yes.delegated).toHaveBeenCalledTimes(1);

    const review = { ...ask, delegable: true };
    for (const reply of [{ action: "accept", content: { confirm: true } }, { action: "accept", content: { delegate: true } }, { action: "decline", content: both }] as Reply[]) {
      const f = fakeServer(FORM, reply);
      await f.confirm!(review);
      expect(f.delegated).not.toHaveBeenCalled();
    }
    // Not offered for a block or an overwrite, and an answer nobody asked for is ignored.
    const other = fakeServer(FORM, { action: "accept", content: both });
    expect(await other.confirm!(ask)).toBe(true);
    expect(other.delegated).not.toHaveBeenCalled();
  });

  it("agentMayApprove: acknowledge_risk skips the form for a review, never for a block or an overwrite", async () => {
    const base = await vetAs("one", "review");
    const no = fakeServer(FORM, { action: "decline" });
    const o = { agentMayApprove: true, confirm: no.confirm };
    // Without the flag the user is still asked.
    await expect(installSkill("o/r/one", SHA, opts(o))).rejects.toThrow(/user declined/);
    expect(no.asked).toHaveLength(1);
    await installSkill("o/r/one", SHA, opts({ ...o, acknowledgeRisk: true }));
    expect(no.asked).toHaveLength(1);

    const file = join(project, ".claude", "skills", "one", "SKILL.md");
    await writeFile(file, "my edits");
    await expect(installSkill("o/r/one", SHA, opts({ ...o, acknowledgeRisk: true, overwrite: true }))).rejects.toThrow(/user declined to overwrite/);
    expect(await readFile(file, "utf8")).toBe("my edits");

    await vetMcpAs("srv", "block", base);
    await expect(installMcp("io.test/srv", "1.0.0", opts({ ...o, acknowledgeRisk: true, force: true }))).rejects.toThrow(/user declined/);
    expect(no.asked).toHaveLength(3);
  });

  it("block: asks too, and records forced; MCP installs go through the same gate", async () => {
    const base = await vetAs("one", "block");
    await vetMcpAs("srv", "block", base);
    const no = fakeServer(FORM, { action: "accept", content: { confirm: false } });
    await expect(installMcp("io.test/srv", "1.0.0", opts({ force: true, confirm: no.confirm }))).rejects.toThrow(/user declined/);
    expect(await readdir(project)).toEqual([]);
    const yes = fakeServer(FORM);
    // The user's yes alone is not enough for a block: the agent must also pass force, and no form is shown without it.
    await expect(installMcp("io.test/srv", "1.0.0", opts({ confirm: yes.confirm }))).rejects.toThrow(/verdict is BLOCK/);
    expect(yes.asked).toHaveLength(0);
    await installMcp("io.test/srv", "1.0.0", opts({ force: true, confirm: yes.confirm }));
    expect(yes.asked[0]!.message).toMatch(/BLOCKED\?\nItem: io\.test\/srv\nVerdict: block/);
    expect((await readLock("project", project)).entries["mcp:srv"]).toMatchObject({ verdict: "block", forced: true });
  });

  it("allow: nobody is asked", async () => {
    await vetAs("one", "allow");
    const f = fakeServer(FORM, { action: "decline" });
    await installSkill("o/r/one", SHA, opts({ confirm: f.confirm }));
    expect(f.asked).toEqual([]);
  });

  it("overwrite: local edits are replaced only on the user's yes", async () => {
    await vetAs("one", "allow");
    await installSkill("o/r/one", SHA, opts());
    const file = join(project, ".claude", "skills", "one", "SKILL.md");
    await writeFile(file, "my edits");
    const no = fakeServer(FORM, { action: "decline" });
    await expect(installSkill("o/r/one", SHA, opts({ overwrite: true, confirm: no.confirm }))).rejects.toThrow(/user declined to overwrite the local edits/);
    expect(await readFile(file, "utf8")).toBe("my edits");
    const yes = fakeServer(FORM);
    await installSkill("o/r/one", SHA, opts({ confirm: yes.confirm }));
    expect(yes.asked).toHaveLength(1);
    expect(await readFile(file, "utf8")).toContain("body of one");
  });

  it("without elicitation the agent's flags are still required", async () => {
    await vetAs("one", "review");
    const f = fakeServer({});
    await expect(installSkill("o/r/one", SHA, opts({ confirm: f.confirm }))).rejects.toThrow(/needs review.*acknowledge_risk=true/);
    await installSkill("o/r/one", SHA, opts({ acknowledgeRisk: true, confirm: f.confirm }));
    await writeFile(join(project, ".claude", "skills", "one", "SKILL.md"), "my edits");
    await expect(installSkill("o/r/one", SHA, opts({ acknowledgeRisk: true, confirm: f.confirm }))).rejects.toThrow(/overwrite=true/);
  });
});
