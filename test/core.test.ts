import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { decide } from "../src/verdict.js";
import { parseSkillRef } from "../src/ref.js";
import { sanitize } from "../src/sanitize.js";
import { readTar } from "../src/sources/packages.js";
import { isPrivate } from "../src/sources/safeFetch.js";
import { profileProject } from "../src/profile.js";
import { hashFiles } from "../src/fetchSkill.js";
import type { LlmReview } from "../src/types.js";

const noLlm: LlmReview = { status: "skipped", reason: "test" };

describe("decide", () => {
  it("allows clean text-only skills without a semantic review", () => {
    expect(decide({ staticFindings: [], llm: noLlm, partnerAudits: [], hasCode: false }).verdict).toBe("allow");
  });
  it("requires review for code when no semantic review ran", () => {
    expect(decide({ staticFindings: [], llm: noLlm, partnerAudits: [], hasCode: true }).verdict).toBe("review");
  });
  it("blocks on critical or high static findings", () => {
    const crit = [{ rule: "pipe-to-shell", severity: "critical" as const, file: "a", message: "" }];
    expect(decide({ staticFindings: crit, llm: noLlm, partnerAudits: [], hasCode: false }).verdict).toBe("block");
  });
  it("sends high model or partner ratings to review, not block", () => {
    const llm: LlmReview = { status: "ok", risk: "high", matchesDescription: true };
    expect(decide({ staticFindings: [], llm, partnerAudits: [], hasCode: false }).verdict).toBe("review");
    const audits = [{ provider: "Snyk", status: "fail", risk: "HIGH" }];
    expect(decide({ staticFindings: [], llm: { status: "ok", risk: "safe" }, partnerAudits: audits, hasCode: false })).toMatchObject({ verdict: "review", risk: "high" });
  });
  it("flags description mismatch and refusals", () => {
    expect(decide({ staticFindings: [], llm: { status: "ok", risk: "low", matchesDescription: false }, partnerAudits: [], hasCode: false }).verdict).toBe("review");
    expect(decide({ staticFindings: [], llm: { status: "refused" }, partnerAudits: [], hasCode: false }).verdict).toBe("review");
  });
});

describe("parseSkillRef", () => {
  it("parses skills.sh ids, explicit paths, refs and URLs", () => {
    expect(parseSkillRef("clerk/skills/clerk-nextjs-patterns")).toEqual({ owner: "clerk", repo: "skills", skill: "clerk-nextjs-patterns", ref: undefined });
    expect(parseSkillRef("o/r:skills/foo@v1.2")).toMatchObject({ owner: "o", repo: "r", path: "skills/foo", skill: "foo", ref: "v1.2" });
    expect(parseSkillRef("o/r:")).toMatchObject({ path: "", skill: "r" });
    expect(parseSkillRef("https://github.com/o/r/tree/main/skills/bar")).toMatchObject({ ref: "main", path: "skills/bar", skill: "bar" });
  });
  it("rejects traversal and junk", () => {
    expect(() => parseSkillRef("o/r:../../etc")).toThrow();
    expect(() => parseSkillRef("not a ref")).toThrow();
    expect(() => parseSkillRef("o/r/s@bad ref")).toThrow();
  });
});

describe("sanitize", () => {
  it("strips ANSI, controls and invisible characters, and truncates", () => {
    expect(sanitize("a\u001b[31mb\u0007c​d‮e")).toBe("abcde");
    expect(sanitize("x".repeat(50), 10)).toHaveLength(10);
  });
});

function tarEntry(name: string, body: string, type = "0", mode = 0o644): Buffer {
  const h = Buffer.alloc(512);
  h.write(name, 0, 100);
  h.write(mode.toString(8).padStart(7, "0") + "\0", 100);
  h.write(Buffer.byteLength(body).toString(8).padStart(11, "0") + "\0", 124);
  h.write(type, 156);
  h.write("ustar\0", 257);
  const data = Buffer.alloc(Math.ceil(Buffer.byteLength(body) / 512) * 512);
  data.write(body);
  return Buffer.concat([h, data]);
}

describe("readTar", () => {
  it("reads regular files, strips package/, and refuses traversal and links", () => {
    const tar = Buffer.concat([
      tarEntry("package/package.json", '{"name":"x"}'),
      tarEntry("package/bin/cli.js", "console.log(1)", "0", 0o755),
      tarEntry("package/../../evil.sh", "rm -rf ~"),
      tarEntry("package/link", "", "2"),
      Buffer.alloc(1024),
    ]);
    const { files, skipped } = readTar(tar);
    expect(files.map((f) => [f.path, f.executable])).toEqual([["package.json", false], ["bin/cli.js", true]]);
    expect(skipped.map((s) => s.reason)).toEqual(["path traversal in archive", "non-regular tar entry (type 2)"]);
  });
});

describe("isPrivate", () => {
  it("detects private and loopback addresses", () => {
    for (const ip of ["127.0.0.1", "10.1.2.3", "192.168.0.1", "172.20.0.1", "169.254.169.254", "::1", "fd00::1"]) expect(isPrivate(ip)).toBe(true);
    for (const ip of ["8.8.8.8", "172.32.0.1", "2606:4700::1111"]) expect(isPrivate(ip)).toBe(false);
  });
});

describe("hashFiles", () => {
  it("is order-independent and content-sensitive", () => {
    const a = { path: "a", content: Buffer.from("1") };
    const b = { path: "b", content: Buffer.from("2") };
    expect(hashFiles([a, b])).toBe(hashFiles([b, a]));
    expect(hashFiles([a, b])).not.toBe(hashFiles([a, { path: "b", content: Buffer.from("3") }]));
  });
});

describe("profileProject", () => {
  it("detects stack signals and installed skills locally", async () => {
    const dir = await mkdtemp(join(tmpdir(), "skillscout-"));
    await writeFile(join(dir, "package.json"), JSON.stringify({ dependencies: { next: "16", "@prisma/client": "6", stripe: "1" }, devDependencies: { "@playwright/test": "1" } }));
    await writeFile(join(dir, "requirements.txt"), "fastapi==0.1\npytest>=8\n");
    await writeFile(join(dir, "Dockerfile"), "FROM node");
    await mkdir(join(dir, "src"));
    await writeFile(join(dir, "src", "a.ts"), "");
    await mkdir(join(dir, "node_modules", "x"), { recursive: true });
    await writeFile(join(dir, "node_modules", "x", "b.py"), "");
    await mkdir(join(dir, ".claude", "skills", "mine"), { recursive: true });
    await writeFile(join(dir, ".claude", "skills", "mine", "SKILL.md"), "---\nname: mine\ndescription: local skill\n---\n");
    await writeFile(join(dir, ".mcp.json"), JSON.stringify({ mcpServers: { github: {} } }));

    const p = await profileProject(dir);
    expect(p.tags).toEqual(expect.arrayContaining(["nextjs", "prisma", "stripe", "playwright", "fastapi", "pytest", "docker", "mcp"]));
    expect(p.languages.map((l) => l.name)).toEqual(["TypeScript"]); // node_modules skipped
    expect(p.installed).toEqual(expect.arrayContaining([
      expect.objectContaining({ name: "mine", kind: "skill", scope: "project" }),
      expect.objectContaining({ name: "github", kind: "mcp" }),
    ]));
    expect(p.suggestedQueries).toContain("nextjs");
  });
});

describe("adjustForPackage", () => {
  it("caps documentation findings for MCP packages but not code findings", async () => {
    const { adjustForPackage } = await import("../src/vetMcp.js");
    expect(adjustForPackage({ rule: "bypass-safety", severity: "high", file: "README.md", message: "m" }).severity).toBe("low");
    expect(adjustForPackage({ rule: "pipe-to-shell", severity: "critical", file: "docs/x.md", message: "m" }).severity).toBe("medium");
    expect(adjustForPackage({ rule: "pipe-to-shell", severity: "critical", file: "dist/index.js", message: "m" }).severity).toBe("critical");
    expect(adjustForPackage({ rule: "possible-exfiltration", severity: "high", file: "dist/api.js", message: "m" }).severity).toBe("medium");
  });
});
