import { createHash } from "node:crypto";
import { mkdtemp, mkdir, readdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { LlmReview, VetResult } from "../src/types.js";

// Synthetic GitHub: no network. Every http call made by the code under test lands here.
const net = vi.hoisted(() => ({
  truncated: false,
  tree: [] as { path: string; mode: string; type: "blob" | "tree"; size?: number }[],
  blobs: {} as Record<string, string>,
  llm: { status: "skipped", reason: "no key" } as { status: string; reason?: string; risk?: string; summary?: string },
  llmCalls: 0,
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
      if (/\/git\/trees\//.test(url)) return { tree: net.tree, truncated: net.truncated };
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

// The model review is never called for real.
vi.mock("../src/scan/llm.js", () => ({
  llmReview: async () => {
    net.llmCalls++;
    return { ...net.llm };
  },
}));

import { fetchSkill } from "../src/fetchSkill.js";
import { getTree } from "../src/sources/github.js";
import { decide } from "../src/verdict.js";
import { VERSION } from "../src/version.js";
import { isReusable, loadReusableVet, loadVet, modelReviewPossible, saveVet, vetKey } from "../src/vetCache.js";
import { notScannedFindings } from "../src/vetMcp.js";
import { fetchPlugin, vetPlugin } from "../src/vetPlugin.js";
import { vetSkill } from "../src/vetSkill.js";

const SHA = "a".repeat(40);
const ENV_KEYS = ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "SKILLSCOUT_LLM_REVIEW"] as const;
let cache: string;

beforeAll(() => {
  process.env.GITHUB_TOKEN = "test-token"; // keeps githubToken() from shelling out to `gh`
});

beforeEach(async () => {
  cache = await mkdtemp(join(tmpdir(), "skillscout-gaps-"));
  process.env.SKILLSCOUT_CACHE_DIR = cache;
  for (const k of ENV_KEYS) delete process.env[k];
  net.truncated = false;
  net.llm = { status: "skipped", reason: "no key" };
  net.llmCalls = 0;
  net.tree = [
    { path: "skills/demo", mode: "040000", type: "tree" },
    { path: "skills/demo/SKILL.md", mode: "100644", type: "blob", size: 60 },
    { path: "plug/.claude-plugin/plugin.json", mode: "100644", type: "blob", size: 40 },
    { path: "plug/commands/hello.md", mode: "100644", type: "blob", size: 20 },
  ];
  net.blobs = {
    "skills/demo/SKILL.md": "---\nname: demo\ndescription: Formats tables.\n---\nFormat tables neatly.\n",
    "plug/.claude-plugin/plugin.json": JSON.stringify({ name: "plug", description: "Says hello." }),
    "plug/commands/hello.md": "Say hello to the user.\n",
  };
});

afterEach(() => {
  for (const k of ENV_KEYS) delete process.env[k];
});

const vet = (over: Partial<VetResult> = {}): VetResult => ({
  kind: "skill",
  id: "o/r:skills/demo",
  source: "o/r",
  path: "skills/demo",
  sha: SHA,
  contentHash: "sha256:x",
  name: "demo",
  description: "",
  verdict: "allow",
  risk: "safe",
  reasons: [],
  staticFindings: [],
  llm: { status: "ok", risk: "safe" },
  partnerAudits: [],
  provenance: { notes: [] },
  files: [],
  skipped: [],
  vettedAt: new Date().toISOString(),
  ...over,
});

describe("gap 1: files an MCP package scan left out reach the verdict", () => {
  const cleanReview: LlmReview = { status: "ok", risk: "safe", matchesDescription: true };
  const verdictOf = (skipped: { path: string; reason: string }[], bundled: string[] = []) =>
    decide({ staticFindings: notScannedFindings(skipped, bundled), llm: cleanReview, partnerAudits: [], hasCode: true, reviewMayDowngradeStatic: true }).verdict;

  it("nothing skipped adds nothing, and a clean package can still be allowed", () => {
    expect(notScannedFindings([])).toEqual([]);
    expect(verdictOf([])).toBe("allow");
  });

  it("an oversized bundle, a link and an over-limit file are medium not-scanned findings that force review", () => {
    const skipped = [
      { path: "dist/server.js", reason: "file larger than 1000000 bytes" },
      { path: "lib/run.js", reason: "non-regular tar entry (type 2)" },
      { path: "src/z.py", reason: "file count limit" },
    ];
    const f = notScannedFindings(skipped);
    expect(f.map((x) => [x.rule, x.severity, x.file])).toEqual([
      ["not-scanned", "medium", "dist/server.js"],
      ["not-scanned", "medium", "lib/run.js"],
      ["not-scanned", "medium", "src/z.py"],
    ]);
    expect(f[0]!.message).toBe("Not scanned: file larger than 1000000 bytes");
    for (const s of skipped) expect(verdictOf([s])).toBe("review");
  });

  it("caps only oversized documentation; code under docs/ or tests/, and odd entries named like docs, stay medium", () => {
    const f = notScannedFindings([
      { path: "CHANGELOG.md", reason: "file larger than 1000000 bytes" },
      { path: "docs/server.js", reason: "file larger than 1000000 bytes" },
      { path: "test/fixture.py", reason: "file count limit" },
      { path: "README.md", reason: "non-regular tar entry (type 1)" },
      { path: "../../evil.txt", reason: "path traversal in archive" },
      { path: "notes.txt", reason: "encrypted entry" },
    ]);
    const sev = Object.fromEntries(f.map((x) => [x.file, x.severity]));
    expect(sev).toEqual({
      "CHANGELOG.md": "low",
      "docs/server.js": "medium",
      "test/fixture.py": "medium",
      "README.md": "medium",
      "../../evil.txt": "medium",
      "notes.txt": "medium",
    });
    expect(verdictOf([{ path: "CHANGELOG.md", reason: "file larger than 1000000 bytes" }])).toBe("allow");
    expect(verdictOf([{ path: "docs/server.js", reason: "file larger than 1000000 bytes" }])).toBe("review");
  });

  it("reports dropped bundled dependencies once, counting skipped entries under node_modules too", () => {
    const f = notScannedFindings(
      [{ path: "node_modules/dep/big.js", reason: "file larger than 1000000 bytes" }],
      ["node_modules/dep/index.js", "node_modules/dep/package.json"],
    );
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ rule: "bundled-deps-not-scanned", severity: "medium", file: "node_modules/" });
    expect(f[0]!.message).toContain("3 file(s)");
    expect(verdictOf([], ["node_modules/dep/index.js"])).toBe("review");
  });

  it("bounds the list without letting documentation hide skipped code", () => {
    const docs = Array.from({ length: 40 }, (_, i) => ({ path: `docs/p${i}.md`, reason: "file count limit" }));
    const code = Array.from({ length: 30 }, (_, i) => ({ path: `src/m${i}.js`, reason: "file count limit" }));
    const f = notScannedFindings([...docs, ...code]);
    expect(f).toHaveLength(26);
    expect(f.slice(0, 25).every((x) => x.severity === "medium" && x.file.startsWith("src/"))).toBe(true);
    expect(f[25]).toMatchObject({ rule: "not-scanned", severity: "medium", file: "(package)" });
    expect(f[25]!.message).toContain("45 more file(s), 5 of them not documentation");

    const onlyDocs = notScannedFindings(docs);
    expect(onlyDocs[25]).toMatchObject({ severity: "low" });
    expect(onlyDocs.every((x) => x.severity === "low")).toBe(true);
  });

  it("strips control characters from archive-supplied paths", () => {
    const [f] = notScannedFindings([{ path: "a\u001b[31m‮b.js", reason: "file count limit" }]);
    expect(f!.file).toBe("ab.js");
  });
});

describe("gap 4: vet cache key and reuse policy", () => {
  it("keys on the skillscout version as well as kind, id and pin", async () => {
    expect(VERSION).toMatch(/^\d+\.\d+\.\d+/);
    expect(vetKey("skill", "o/r:p", SHA)).toBe(vetKey("skill", "o/r:p", SHA, VERSION));
    expect(vetKey("skill", "o/r:p", SHA, "0.0.1")).not.toBe(vetKey("skill", "o/r:p", SHA, "0.0.2"));
    expect(vetKey("skill", "o/r:p", SHA)).not.toBe(vetKey("plugin", "o/r:p", SHA));

    await saveVet(vet());
    expect(await readdir(join(cache, "vet"))).toEqual([`${vetKey("skill", "o/r:skills/demo", SHA)}.json`]);
    expect((await loadVet("skill", "o/r:skills/demo", SHA))?.verdict).toBe("allow");
  });

  it("does not find a result stored by another version, or under the old unversioned key", async () => {
    await mkdir(join(cache, "vet"), { recursive: true });
    const id = "o/r:skills/demo";
    const oldScheme = createHash("sha256").update(`skill\0${id}\0${SHA}`).digest("hex").slice(0, 32);
    for (const name of [oldScheme, vetKey("skill", id, SHA, "0.0.1")]) {
      await writeFile(join(cache, "vet", `${name}.json`), JSON.stringify(vet()));
    }
    expect(await loadVet("skill", id, SHA)).toBeUndefined();
    expect(await loadReusableVet("skill", id, SHA)).toBeUndefined();
  });

  it("modelReviewPossible follows the key and the off switch", () => {
    expect(modelReviewPossible({})).toBe(false);
    expect(modelReviewPossible({ ANTHROPIC_API_KEY: "  " })).toBe(false);
    expect(modelReviewPossible({ ANTHROPIC_API_KEY: "k" })).toBe(true);
    expect(modelReviewPossible({ ANTHROPIC_AUTH_TOKEN: "t" })).toBe(true);
    expect(modelReviewPossible({ ANTHROPIC_API_KEY: "k", SKILLSCOUT_LLM_REVIEW: "off" })).toBe(false);
  });

  it("isReusable: an unreviewed result is replayed only while no review is possible", () => {
    const key = { ANTHROPIC_API_KEY: "k" };
    const skipped = vet({ llm: { status: "skipped", reason: "no key" } });
    const errored = vet({ llm: { status: "error", reason: "Rate limited" } });
    expect(isReusable(skipped, {})).toBe(true);
    expect(isReusable(errored, {})).toBe(true);
    expect(isReusable(skipped, key)).toBe(false);
    expect(isReusable(errored, key)).toBe(false);
    expect(isReusable(skipped, { ...key, SKILLSCOUT_LLM_REVIEW: "off" })).toBe(true);
    expect(isReusable(vet(), key)).toBe(true);
    expect(isReusable(vet({ llm: { status: "refused", risk: "high" } }), key)).toBe(true);
  });

  it("loadReusableVet applies the policy; loadVet (the install lookup) does not", async () => {
    await saveVet(vet({ llm: { status: "error", reason: "Rate limited" } }));
    expect(await loadReusableVet("skill", "o/r:skills/demo", SHA)).toBeDefined();
    process.env.ANTHROPIC_API_KEY = "test-key";
    expect(await loadReusableVet("skill", "o/r:skills/demo", SHA)).toBeUndefined();
    expect(await loadVet("skill", "o/r:skills/demo", SHA)).toBeDefined();
  });

  it("vetSkill re-vets a keyless result once a key is set, then caches the reviewed one", async () => {
    const ref = { owner: "o", repo: "r", skill: "demo", path: "skills/demo", ref: SHA };

    const first = await vetSkill(ref);
    expect(first.fetched).toBeDefined();
    expect(first.result.llm.status).toBe("skipped");
    expect((await vetSkill(ref)).fetched).toBeUndefined(); // cache hit while no review is possible
    expect(net.llmCalls).toBe(1);

    process.env.ANTHROPIC_API_KEY = "test-key";
    net.llm = { status: "error", reason: "Rate limited by the Anthropic API; retry later." };
    expect((await vetSkill(ref)).result.llm.status).toBe("error");
    expect(net.llmCalls).toBe(2);

    net.llm = { status: "ok", risk: "safe", summary: "fine" };
    const reviewed = await vetSkill(ref); // the errored result is not replayed either
    expect(reviewed.fetched).toBeDefined();
    expect(reviewed.result.llm.status).toBe("ok");
    expect(net.llmCalls).toBe(3);

    expect((await vetSkill(ref)).fetched).toBeUndefined();
    expect(net.llmCalls).toBe(3);

    // What install_skill does: same id and sha as the vet that just ran.
    expect((await loadVet("skill", reviewed.result.id, reviewed.result.sha))?.llm.status).toBe("ok");
  });

  it("an install right after a keyless vet still finds that vet, even if a key appears in between", async () => {
    const { result } = await vetSkill({ owner: "o", repo: "r", skill: "demo", path: "skills/demo", ref: SHA });
    process.env.ANTHROPIC_API_KEY = "test-key";
    expect((await loadVet("skill", result.id, result.sha))?.contentHash).toBe(result.contentHash);
  });

  it("vetPlugin follows the same policy", async () => {
    const ref = { owner: "o", repo: "r", skill: "plug", path: "plug", ref: SHA };
    const first = await vetPlugin(ref);
    expect(first.llm.status).toBe("skipped");
    await vetPlugin(ref);
    expect(net.llmCalls).toBe(1);

    process.env.ANTHROPIC_API_KEY = "test-key";
    net.llm = { status: "ok", risk: "safe" };
    expect((await vetPlugin(ref)).llm.status).toBe("ok");
    expect(net.llmCalls).toBe(2);
    await vetPlugin(ref);
    expect(net.llmCalls).toBe(2);
    expect((await loadVet("plugin", first.id, first.sha))?.llm.status).toBe("ok");
  });
});

describe("gap 5: a truncated GitHub tree is refused", () => {
  it("getTree returns a complete listing and throws on a truncated one", async () => {
    expect((await getTree("o", "r", SHA)).length).toBe(4);
    net.truncated = true;
    await expect(getTree("o", "r", SHA)).rejects.toThrow(/incomplete file list for o\/r@a{12}/);
  });

  it("surfaces as a failed fetch or vet for skills and plugins, and nothing is cached", async () => {
    net.truncated = true;
    const skill = { owner: "o", repo: "r", skill: "demo", path: "skills/demo", ref: SHA };
    const plugin = { owner: "o", repo: "r", skill: "plug", path: "plug", ref: SHA };
    await expect(fetchSkill(skill)).rejects.toThrow(/incomplete file list/);
    await expect(vetSkill(skill)).rejects.toThrow(/incomplete file list/);
    await expect(fetchPlugin(plugin)).rejects.toThrow(/incomplete file list/);
    await expect(vetPlugin(plugin)).rejects.toThrow(/incomplete file list/);
    expect(await loadVet("skill", "o/r:skills/demo", SHA)).toBeUndefined();
    expect(net.llmCalls).toBe(0);
  });
});
