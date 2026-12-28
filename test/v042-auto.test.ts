import { beforeEach, describe, expect, it } from "vitest";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AUTO, alreadyCovered, fitsProject, pendingNote, popularEnough, searchMostlyFailed, refresh, sessionStart, stateFile, type RefreshDeps, type SuggestState } from "../src/autoSuggest.js";
import { profileProject } from "../src/profile.js";
import { sameSkillName } from "../src/search.js";
import type { VetResult } from "../src/types.js";

const SHA = "b".repeat(40);
let project: string;
let claudeDir: string;

beforeEach(async () => {
  const home = await mkdtemp(join(tmpdir(), "skillscout-auto-home-"));
  process.env.HOME = process.env.USERPROFILE = home;
  claudeDir = join(home, ".claude");
  process.env.CLAUDE_CONFIG_DIR = claudeDir;
  process.env.SKILLSCOUT_CACHE_DIR = await mkdtemp(join(tmpdir(), "skillscout-auto-cache-"));
  delete process.env.SKILLSCOUT_AUTO;
  delete process.env.SKILLSCOUT_AUTO_LLM;
  delete process.env.SKILLSCOUT_LLM_REVIEW;
  project = await mkdtemp(join(tmpdir(), "skillscout-auto-proj-"));
  await mkdir(join(project, ".git"));
  await writeFile(join(project, "package.json"), JSON.stringify({ dependencies: { next: "15.0.0", react: "19.0.0" } }));
});

async function writeSkill(dir: string, name: string, description = "a skill") {
  await mkdir(join(dir, name), { recursive: true });
  await writeFile(join(dir, name, "SKILL.md"), `---\nname: ${name}\ndescription: ${description}\n---\nbody\n`);
}

async function installPlugin(key: string, skills: string[], entry: object = {}) {
  const path = join(claudeDir, "plugins", "cache", key.replace("@", "-"));
  for (const s of skills) await writeSkill(join(path, "skills"), s);
  const regFile = join(claudeDir, "plugins", "installed_plugins.json");
  const reg = await readFile(regFile, "utf8").then((t) => JSON.parse(t), () => ({ version: 2, plugins: {} }));
  reg.plugins[key] = [{ scope: "user", installPath: path, version: "1.0.0", ...entry }];
  await mkdir(join(claudeDir, "plugins"), { recursive: true });
  await writeFile(regFile, JSON.stringify(reg));
}

describe("skills inside plugins count as installed", () => {
  it("lists skills of enabled plugins, for this project or user-wide, and counts them in the context cost", async () => {
    await installPlugin("vercel@market", ["react-best-practices", "nextjs"]);
    await installPlugin("off@market", ["disabled-skill"]);
    await installPlugin("elsewhere@market", ["other-project-skill"], { scope: "project", projectPath: "/some/other/project" });
    await installPlugin("here@market", ["this-project-skill"], { scope: "local", projectPath: project });
    await writeFile(join(claudeDir, "settings.json"), JSON.stringify({ enabledPlugins: { "off@market": false, "vercel@market": true } }));
    const p = await profileProject(project, "claude");
    const plugin = p.installed.filter((i) => i.plugin).map((i) => `${i.plugin}:${i.name}:${i.scope}`).sort();
    expect(plugin).toEqual(["here:this-project-skill:project", "vercel:nextjs:user", "vercel:react-best-practices:user"]);
    expect(p.contextCost.pluginSkills).toBe(3);
  });

  it("ignores a missing or malformed plugin registry", async () => {
    await mkdir(join(claudeDir, "plugins"), { recursive: true });
    await writeFile(join(claudeDir, "plugins", "installed_plugins.json"), "{nope");
    expect((await profileProject(project, "claude")).installed.filter((i) => i.plugin)).toEqual([]);
  });

  it("is Claude Code only", async () => {
    await installPlugin("vercel@market", ["react-best-practices"]);
    expect((await profileProject(project, "codex")).installed.filter((i) => i.plugin)).toEqual([]);
  });
});

describe("same skill under another name", () => {
  const t = (s: string) => new Set(s.split("-"));
  it("matches reordered words and a one-word vendor prefix", () => {
    expect(sameSkillName(t("react-best-practices"), t("vercel-react-best-practices"))).toBe(true);
    expect(sameSkillName(t("playwright-testing"), t("testing-playwright"))).toBe(true);
  });
  it("does not let a short or different name hide a candidate", () => {
    expect(sameSkillName(t("react"), t("react-testing"))).toBe(false);
    expect(sameSkillName(t("react-best-practices"), t("react-native-best-practices-guide"))).toBe(false);
    expect(sameSkillName(t("nextjs-auth"), t("nextjs-cache"))).toBe(false);
  });
});

describe("what fits a project", () => {
  const c = (why?: string[]) => ({ kind: "skill" as const, ref: "o/r/s", name: "s", matchedQueries: [], score: 1, why });
  const tags = ["nextjs", "react"];
  it("needs one of the project's frameworks or services in the description, and nothing foreign or unknown", () => {
    expect(fitsProject(c(["uses nextjs, react"]), tags)).toBe(true);
    expect(fitsProject(c(["uses typescript, react"]), tags)).toBe(true);
    expect(fitsProject(c(["uses typescript"]), tags)).toBe(false); // the language alone is too broad
    expect(fitsProject(c(["uses react", "also targets react-native (not detected in project)"]), tags)).toBe(false);
    expect(fitsProject(c(["description unavailable"]), tags)).toBe(false);
    expect(fitsProject(c(undefined), tags)).toBe(false);
  });
});

function vet(verdict: VetResult["verdict"], extra: Partial<VetResult> = {}): VetResult {
  return {
    kind: "skill", id: "o/r/s", source: "o/r", path: "s", sha: SHA, contentHash: "sha256:x", name: "s", description: "Next.js helper",
    verdict, risk: verdict === "allow" ? "safe" : "medium", reasons: [`because ${verdict}`], staticFindings: [], llm: { status: "skipped" },
    partnerAudits: [], provenance: { notes: [] }, files: [], skipped: [], vettedAt: "2026-12-08T00:00:00Z", ...extra,
  } as VetResult;
}

function fakeDeps(cands: { ref: string; kind?: "skill" | "mcp"; why?: string[] }[], verdicts: Record<string, VetResult | Error>, updates: object[] = [], searchErrors: string[] = []): RefreshDeps & { vetted: string[] } {
  const vetted: string[] = [];
  const get = (ref: string) => {
    vetted.push(ref);
    const v = verdicts[ref];
    if (v instanceof Error) throw v;
    return v ?? vet("allow");
  };
  return {
    vetted,
    search: (async () => ({ candidates: cands.map((c) => ({ kind: c.kind ?? "skill", ref: c.ref, name: c.ref.split("/").pop()!, matchedQueries: [], score: 1, why: c.why ?? ["uses nextjs"], installs: 5000, weeklyDownloads: 5000 })), errors: searchErrors })) as never,
    vetSkill: (async (r: { owner: string; repo: string; skill: string }) => ({ result: get(`${r.owner}/${r.repo}/${r.skill}`) })) as never,
    vetMcp: (async (name: string) => get(name)) as never,
    checkUpdates: (async (_d: string, scope: string) => (scope === "project" ? updates : [])) as never,
  };
}

describe("the background refresh", () => {
  it("keeps vetted allow and review items that fit, drops blocked ones and failures, and stops at the limit", async () => {
    const deps = fakeDeps(
      [{ ref: "o/r/blocked" }, { ref: "o/r/broken" }, { ref: "o/r/off-topic", why: ["also targets vue (not detected in project)"] }, { ref: "o/r/a" }, { ref: "o/r/b" }, { ref: "o/r/c" }, { ref: "o/r/d" }],
      { "o/r/blocked": vet("block"), "o/r/broken": new Error("rate limited"), "o/r/b": vet("review") },
    );
    const s = await refresh(project, deps);
    expect(deps.vetted).toEqual(["o/r/blocked", "o/r/broken", "o/r/a", "o/r/b", "o/r/c"]); // off-topic never vetted; AUTO.vetAtMost = 5
    expect(s.suggestions.map((x) => [x.id, x.verdict, x.pin])).toEqual([["o/r/a", "allow", SHA], ["o/r/b", "review", SHA], ["o/r/c", "allow", SHA]]);
    expect(s.errors).toEqual(["o/r/broken: rate limited"]);
    expect(AUTO.keep).toBe(3);
  });

  it("turns the billed model review off unless asked", async () => {
    await refresh(project, fakeDeps([], {}));
    expect(process.env.SKILLSCOUT_LLM_REVIEW).toBe("off");
  });

  it("an MCP server with no install plan is not suggested; one with a plan carries its pin and env names", async () => {
    const plan = { serverName: "x", config: { command: "npx", args: ["-y", "x@1.2.3"] }, requiredEnv: [{ name: "X_TOKEN", secret: true }] };
    const s = await refresh(
      project,
      fakeDeps([{ ref: "io.x/none", kind: "mcp" }, { ref: "io.x/ok", kind: "mcp" }], { "io.x/none": vet("allow", { kind: "mcp", sha: "1.0.0" }), "io.x/ok": vet("allow", { kind: "mcp", sha: "1.2.3", mcpInstall: plan as never }) }),
    );
    expect(s.suggestions.map((x) => [x.id, x.pin, x.requiredEnv])).toEqual([["io.x/ok", "1.2.3", ["X_TOKEN"]]]);
  });
});

describe("the SessionStart hook", () => {
  it("starts one refresh for a new project and says nothing, then hands over the suggestions once", async () => {
    const spawned: string[] = [];
    const spawn = (r: string) => spawned.push(r);
    expect(await sessionStart({ cwd: join(project) }, spawn)).toBeUndefined();
    expect(spawned).toEqual([project]);
    expect(await sessionStart({ cwd: project }, spawn)).toBeUndefined(); // a refresh is running: no second one
    expect(spawned).toHaveLength(1);

    await refresh(project, fakeDeps([{ ref: "o/r/a" }, { ref: "o/r/b" }], { "o/r/b": vet("review") }, [{ key: "skill:old", status: "update-available", pinnedVerdict: "allow", newVerdict: "review" }]));
    const out = JSON.parse((await sessionStart({ cwd: project }, spawn))!);
    expect(out.hookSpecificOutput.hookEventName).toBe("SessionStart");
    const text: string = out.hookSpecificOutput.additionalContext;
    expect(text).toContain(`install_skill ref="o/r/a" sha="${SHA}"`);
    expect(text).toMatch(/o\/r\/b\. Fits: uses nextjs\. Verdict: review \(risk medium\)\. Reasons: because review/);
    expect(text).toMatch(/skill:old: update-available, verdict was allow, now review/);
    expect(text).toMatch(/Nothing has been installed/);
    expect(spawned).toHaveLength(1); // fresh state: no refresh

    expect(await sessionStart({ cwd: project }, spawn)).toBeUndefined(); // never twice
    const state: SuggestState = JSON.parse(await readFile(stateFile(project), "utf8"));
    expect(state.offered).toEqual(["o/r/a", "o/r/b", "update:skill:old:review"]);
  });

  it("finds the project root from a subfolder", async () => {
    await mkdir(join(project, "src", "deep"), { recursive: true });
    const spawned: string[] = [];
    await sessionStart({ cwd: join(project, "src", "deep") }, (r) => spawned.push(r));
    expect(spawned).toEqual([project]);
  });

  it("refreshes when the project's stack changes, and never re-offers what was already offered", async () => {
    const spawned: string[] = [];
    await refresh(project, fakeDeps([{ ref: "o/r/a" }], {}));
    await sessionStart({ cwd: project }, (r) => spawned.push(r));
    await writeFile(join(project, "package.json"), JSON.stringify({ dependencies: { next: "15.0.0", react: "19.0.0", stripe: "1.0.0" } }));
    await sessionStart({ cwd: project }, (r) => spawned.push(r));
    expect(spawned).toEqual([project]);
    const deps = fakeDeps([{ ref: "o/r/a" }, { ref: "o/r/new" }], {});
    const s = await refresh(project, deps);
    expect(deps.vetted).toEqual(["o/r/new"]);
    expect(pendingNote(s)!.ids).toEqual(["o/r/new"]);
  });

  it("does nothing when turned off, outside a project, or without a cwd", async () => {
    const spawned: string[] = [];
    const spawn = (r: string) => spawned.push(r);
    process.env.SKILLSCOUT_AUTO = "off";
    expect(await sessionStart({ cwd: project }, spawn)).toBeUndefined();
    delete process.env.SKILLSCOUT_AUTO;
    expect(await sessionStart({ cwd: process.env.HOME }, spawn)).toBeUndefined();
    expect(await sessionStart({}, spawn)).toBeUndefined();
    expect(spawned).toEqual([]);
  });
});

describe("what is worth bringing up unasked", () => {
  const c = (over: object) => ({ kind: "skill" as const, ref: "o/r/s", name: "s", matchedQueries: [], score: 1, ...over });
  const skill = (name: string) => ({ name, kind: "skill" });

  it("needs real usage: installs for a skill, npm downloads for an MCP server", () => {
    expect(popularEnough(c({ installs: AUTO.minInstalls }))).toBe(true);
    expect(popularEnough(c({ installs: 12 }))).toBe(false);
    expect(popularEnough(c({}))).toBe(false);
    expect(popularEnough(c({ kind: "mcp", weeklyDownloads: 50_000 }))).toBe(true);
    expect(popularEnough(c({ kind: "mcp", weeklyDownloads: 182 }))).toBe(false);
    expect(popularEnough(c({ kind: "mcp", distribution: ["remote"] }))).toBe(false);
  });

  it("leaves out a skill whose whole topic an installed skill is named after", () => {
    const tags = ["fastapi", "react-native", "expo", "supabase"];
    const has = [skill("fastapi-patterns"), skill("react-native-patterns")];
    expect(alreadyCovered(c({ why: ["uses fastapi, python"] }), tags, has)).toBe(true);
    expect(alreadyCovered(c({ why: ["uses react-native, expo"] }), tags, has)).toBe(false); // Expo is new
    expect(alreadyCovered(c({ why: ["uses supabase"] }), tags, has)).toBe(false);
    expect(alreadyCovered(c({ why: ["uses fastapi"] }), tags, [skill("fastapi-auth-flows")])).toBe(false);
    expect(alreadyCovered(c({ kind: "mcp", why: ["uses fastapi"] }), tags, has)).toBe(false); // a server is not a skill's duplicate
  });

  it("suggests nothing from a search that mostly failed, keeps that short-lived, and then recovers", async () => {
    expect(searchMostlyFailed(["skills.sh: 6/6 queries failed (HTTP 429)"])).toBe(true);
    expect(searchMostlyFailed(["skills.sh: 1/6 queries failed (HTTP 429)", "o/r/s: gone"])).toBe(false);
    const deps = fakeDeps([{ ref: "io.x/ok", kind: "mcp" }], {}, [], ["skills.sh: 6/6 queries failed (HTTP 429)"]);
    const s = await refresh(project, deps);
    expect([s.searchFailed, s.suggestions, deps.vetted]).toEqual([true, [], []]);

    const spawned: string[] = [];
    await sessionStart({ cwd: project }, (r) => spawned.push(r));
    expect(spawned).toEqual([]); // not on every session start
    await writeFile(stateFile(project), JSON.stringify({ ...s, generatedAt: new Date(Date.now() - AUTO.retryMs - 1000).toISOString() }));
    await sessionStart({ cwd: project }, (r) => spawned.push(r));
    expect(spawned).toEqual([project]);
    const again = await refresh(project, fakeDeps([{ ref: "o/r/a" }], {}));
    expect([again.searchFailed, again.suggestions.length]).toEqual([undefined, 1]);
  });
});

describe("stack detection", () => {
  it("recognizes a Roblox project, but not Nx's project.json", async () => {
    await writeFile(join(project, "package.json"), "{}");
    await writeFile(join(project, "project.json"), "{}");
    expect((await profileProject(project)).tags).toEqual([]);
    await writeFile(join(project, "default.project.json"), "{}");
    await writeFile(join(project, "wally.toml"), "");
    await writeFile(join(project, "main.server.luau"), "print(1)");
    const p = await profileProject(project);
    expect(p.tags.sort()).toEqual(["roblox", "rojo"]);
    expect(p.languages).toEqual([{ name: "Luau", files: 1 }]);
    expect(p.suggestedQueries).toEqual(expect.arrayContaining(["roblox", "rojo", "luau testing"]));
  });

  it("recognizes Redis, Sentry and Postgres drivers in Python", async () => {
    await writeFile(join(project, "package.json"), "{}");
    await writeFile(join(project, "pyproject.toml"), '[project]\ndependencies=["asyncpg>=0.30","redis","sentry-sdk[fastapi]"]\n');
    expect((await profileProject(project)).tags.sort()).toEqual(["postgres", "redis", "sentry"]);
  });
});
