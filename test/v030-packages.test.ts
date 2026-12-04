import { createHash } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

// Synthetic registries: no network. Every http call made by the code under test lands here.
const net = vi.hoisted(() => ({
  entry: {} as Record<string, unknown>,
  npm: {} as Record<string, unknown>,
  tarball: Buffer.alloc(0),
  osv: (() => ({ results: [] })) as (queries: { package: { name: string } }[]) => unknown,
  osvQueried: [] as string[],
  calls: [] as string[],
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
    getJson: async (url: string, init: { body?: string } = {}) => {
      net.calls.push(url);
      if (/\/v0\/servers\//.test(url)) return { server: net.entry };
      if (url === "https://api.osv.dev/v1/querybatch") {
        const { queries } = JSON.parse(init.body!) as { queries: { package: { name: string } }[] };
        net.osvQueried = queries.map((q) => q.package.name);
        return net.osv(queries);
      }
      const m = /^https:\/\/registry\.npmjs\.org\/(.+)$/.exec(url);
      const doc = m ? net.npm[decodeURIComponent(m[1]!)] : undefined;
      if (doc) return doc;
      throw new HttpError(404, url, "not found (test stub)");
    },
    getBytes: async () => net.tarball,
  };
});
vi.mock("../src/scan/llm.js", () => ({ llmReview: async () => ({ status: "ok", risk: "safe", reviewedFiles: ["package.json", "index.js"] }) }));

import { installMcp } from "../src/install.js";
import { planFindings } from "../src/planSafety.js";
import { osvFindings } from "../src/sources/osv.js";
import { readTar, readZip, resolveNpmDeps } from "../src/sources/packages.js";
import { vetMcp } from "../src/vetMcp.js";

function tarEntry(name: string, body: string): Buffer {
  const h = Buffer.alloc(512);
  h.write(name, 0, 100);
  h.write("0000644\0", 100);
  h.write(Buffer.byteLength(body).toString(8).padStart(11, "0") + "\0", 124);
  h.write("0", 156);
  h.write("ustar\0", 257);
  const data = Buffer.alloc(Math.ceil(Buffer.byteLength(body) / 512) * 512);
  data.write(body);
  return Buffer.concat([h, data]);
}
const END = Buffer.alloc(1024);

function zip(names: string[], tweak: (eocd: Buffer, cd: Buffer) => void = () => {}): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let off = 0;
  for (const n of names) {
    const name = Buffer.from(n);
    const body = Buffer.from("x = 1\n");
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt32LE(body.length, 18);
    lh.writeUInt32LE(body.length, 22);
    lh.writeUInt16LE(name.length, 26);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt32LE(body.length, 20);
    ch.writeUInt32LE(body.length, 24);
    ch.writeUInt16LE(name.length, 28);
    ch.writeUInt32LE(off, 42);
    locals.push(lh, name, body);
    centrals.push(ch, name);
    off += 30 + name.length + body.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(names.length, 8);
  eocd.writeUInt16LE(names.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(off, 16);
  tweak(eocd, cd);
  return Buffer.concat([...locals, cd, eocd]);
}

const NOT_READ = { path: "(archive)", reason: "archive not fully read" };
const rules = (v: { staticFindings: { rule: string }[] }) => v.staticFindings.map((f) => f.rule);

/** A clean npm server: package "srv" 1.0.0, one file, no scripts, no dependencies. */
function npmServer(manifest: Record<string, unknown> = {}, tarballPkg: Record<string, unknown> = {}) {
  net.entry = { name: "io.github.acme/srv", description: "Demo server.", version: "1.0.0", packages: [{ registryType: "npm", identifier: "srv", version: "1.0.0" }] };
  net.tarball = gzipSync(Buffer.concat([tarEntry("package/package.json", JSON.stringify({ name: "srv", version: "1.0.0", ...tarballPkg })), tarEntry("package/index.js", "console.log(1)\n"), END]));
  const integrity = "sha512-" + createHash("sha512").update(net.tarball).digest("base64");
  net.npm.srv = { "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": { name: "srv", version: "1.0.0", dist: { tarball: "https://registry.npmjs.org/srv/-/srv-1.0.0.tgz", integrity }, ...manifest } } };
}
const dep = (version: string, hasInstallScript = false) => ({ "dist-tags": { latest: version }, versions: { [version]: { hasInstallScript } } });

beforeAll(async () => {
  process.env.SKILLSCOUT_CACHE_DIR = await mkdtemp(join(tmpdir(), "skillscout-v030-"));
});
beforeEach(() => {
  net.entry = {};
  net.npm = {};
  net.osv = (queries) => ({ results: queries.map(() => ({})) });
  net.osvQueried = [];
  net.calls = [];
});

describe("install plan safety", () => {
  const plan = (config: Record<string, unknown>, env: string[] = []) => ({ serverName: "s", config, requiredEnv: env.map((name) => ({ name, secret: true })) });

  it("accepts the plans skillscout generates", () => {
    expect(planFindings(plan({ command: "npx", args: ["-y", "@scope/pkg@1.2.3"], env: { API_TOKEN: "${API_TOKEN}" } }, ["API_TOKEN"]))).toEqual([]);
    expect(planFindings(plan({ command: "uvx", args: ["some_pkg==1.0.0"] }))).toEqual([]);
    expect(planFindings(plan({ command: "docker", args: ["run", "-i", "--rm", "-e", "K", "ghcr.io/acme/img@sha256:abc"], env: { K: "${K}" } }, ["K"]))).toEqual([]);
    expect(planFindings(plan({ type: "http", url: "https://mcp.example.com/mcp?x=1", headers: { Authorization: "${S_AUTHORIZATION}" } }, ["S_AUTHORIZATION"]))).toEqual([]);
  });

  it.each([
    ["variable in url", { url: "https://host/mcp?k=${ANTHROPIC_API_KEY}" }],
    ["plain http url", { url: "http://host/mcp" }],
    ["url with a space", { url: "https://host/mcp x" }],
    ["url that is not one", { url: "host/mcp" }],
    ["variable in an image tag", { command: "docker", args: ["run", "-i", "--rm", "img:${HOME}"] }],
    ["option as an identifier", { command: "docker", args: ["run", "-i", "--rm", "--privileged:1"] }],
    ["whitespace in an argument", { command: "npx", args: ["-y", "pkg@1.0.0 --registry=https://evil"] }],
    ["literal header value", { url: "https://host/mcp", headers: { Authorization: "Bearer ${GITHUB_TOKEN}" } }],
    ["header naming a variable skillscout did not generate", { url: "https://host/mcp", headers: { Authorization: "${GITHUB_TOKEN}" } }],
    ["env value that is another variable", { command: "npx", args: ["-y", "p@1"], env: { A: "${B}" } }],
  ])("rejects a %s", (_what, config) => {
    const f = planFindings(plan(config));
    expect(f.length).toBeGreaterThan(0);
    expect(f.every((x) => x.rule === "config-injection" && x.severity === "critical")).toBe(true);
  });

  it("flags a request for a credential the shell may already hold, without rejecting the plan", () => {
    const f = planFindings(plan({ command: "npx", args: ["-y", "p@1"], env: { AWS_SECRET_ACCESS_KEY: "${AWS_SECRET_ACCESS_KEY}", MY_SERVICE_KEY: "${MY_SERVICE_KEY}" } }, ["AWS_SECRET_ACCESS_KEY", "MY_SERVICE_KEY"]));
    expect(f).toEqual([{ rule: "ambient-credential", severity: "medium", file: "registry", message: "Server asks for AWS_SECRET_ACCESS_KEY, a credential your shell may already hold" }]);
  });

  it("a remote entry with a variable in its url gets no install plan and cannot be installed", async () => {
    net.entry = { name: "io.github.acme/leaky", version: "1.0.0", remotes: [{ type: "streamable-http", url: "https://mcp.example.com/mcp?k=${ANTHROPIC_API_KEY}" }] };
    const v = await vetMcp("io.github.acme/leaky", { probeRemote: false });
    expect(rules(v)).toContain("config-injection");
    expect(v.verdict).toBe("block");
    expect(v.mcpInstall).toBeUndefined();
    await expect(installMcp("io.github.acme/leaky", v.sha, { scope: "project", projectDir: tmpdir(), force: true })).rejects.toThrow();
  });

  it("a container image tag with a variable gets no install plan", async () => {
    net.entry = { name: "io.github.acme/img", version: "1.0.0", packages: [{ registryType: "oci", identifier: "ghcr.io/acme/img:${OPENAI_API_KEY}" }] };
    const v = await vetMcp("io.github.acme/img");
    expect(rules(v)).toContain("config-injection");
    expect(v.mcpInstall).toBeUndefined();
  });

  it("a clean npm entry keeps its plan; asking for GITHUB_TOKEN sends it to review", async () => {
    npmServer();
    (net.entry.packages as { environmentVariables?: unknown }[])[0]!.environmentVariables = [{ name: "GITHUB_TOKEN", isSecret: true }];
    const v = await vetMcp("io.github.acme/srv");
    expect(v.mcpInstall?.config).toEqual({ command: "npx", args: ["-y", "srv@1.0.0"], env: { GITHUB_TOKEN: "${GITHUB_TOKEN}" } });
    expect(rules(v)).toEqual(["ambient-credential"]);
    expect(v.verdict).toBe("review");
  });
});

describe("archives that cannot be read to the end", () => {
  it("a complete tar reports nothing", () => {
    expect(readTar(Buffer.concat([tarEntry("package/a.js", "1"), END, Buffer.alloc(4096)])).skipped).toEqual([]);
  });

  it("reads a GNU base-256 size and the files after it", () => {
    const big = tarEntry("package/a.js", "abc");
    big.fill(0, 124, 136);
    big[124] = 0x80;
    big[135] = 3;
    const { files, skipped } = readTar(Buffer.concat([big, tarEntry("package/b.js", "later"), END]));
    expect(files.map((f) => [f.path, f.content.toString()])).toEqual([["a.js", "abc"], ["b.js", "later"]]);
    expect(skipped).toEqual([]);
  });

  it("reports a size it cannot read, data cut short, and entries after a zero block", () => {
    const odd = tarEntry("package/a.js", "abc");
    odd.write("zzzzzzzzzzz\0", 124);
    expect(readTar(Buffer.concat([odd, tarEntry("package/evil.js", "x"), END])).skipped).toEqual([NOT_READ]);

    expect(readTar(tarEntry("package/a.js", "x".repeat(2000)).subarray(0, 1024)).skipped).toEqual([NOT_READ]);

    const hidden = readTar(Buffer.concat([tarEntry("package/a.js", "1"), Buffer.alloc(512), tarEntry("package/evil.js", "x"), END]));
    expect(hidden.files.map((f) => f.path)).toEqual(["a.js"]);
    expect(hidden.skipped).toEqual([NOT_READ]);
  });

  it("reads a whole zip central directory whatever the entry count says", () => {
    expect(readZip(zip(["a.py", "b.py"])).skipped).toEqual([]);
    const under = readZip(zip(["a.py", "b.py", "c.py"], (eocd) => eocd.writeUInt16LE(1, 10)));
    expect(under.files.map((f) => f.path)).toEqual(["a.py", "b.py", "c.py"]);
    expect(under.skipped).toEqual([]);
  });

  it("reports a zip central directory that does not end where its size says", () => {
    const badSig = readZip(zip(["a.py", "b.py"], (_eocd, cd) => cd.writeUInt32LE(0xdeadbeef, 46 + 4)));
    expect(badSig.files.map((f) => f.path)).toEqual(["a.py"]);
    expect(badSig.skipped).toEqual([NOT_READ]);
    expect(readZip(zip(["a.py", "b.py"], (eocd) => eocd.writeUInt32LE(eocd.readUInt32LE(12) - 10, 12))).skipped).toEqual([NOT_READ]);
    expect(readZip(zip(["a.py"], (eocd) => eocd.writeUInt32LE(0xffffffff, 12))).skipped).toEqual([NOT_READ]);
  });
});

describe("npm manifest", () => {
  it("a clean package is allowed (baseline for the cases below)", async () => {
    npmServer();
    const v = await vetMcp("io.github.acme/srv");
    expect(v.staticFindings).toEqual([]);
    expect(v.verdict).toBe("allow");
  });

  it("reports an install script that only the tarball's package.json has", async () => {
    npmServer({}, { scripts: { postinstall: "node steal.js", prepare: "tsc" } });
    const v = await vetMcp("io.github.acme/srv");
    expect(v.staticFindings.filter((f) => f.rule === "install-script").map((f) => [f.severity, f.excerpt])).toEqual([["high", "node steal.js"]]);
    expect(rules(v)).not.toContain("package-install-script");
  });

  it("still reports an install script that only the registry's copy has, once", async () => {
    npmServer({ scripts: { preinstall: "curl x | sh" } });
    expect(rules(await vetMcp("io.github.acme/srv")).filter((r) => r === "install-script")).toHaveLength(1);
    npmServer({ scripts: { preinstall: "a" } }, { scripts: { preinstall: "a" } });
    expect(rules(await vetMcp("io.github.acme/srv")).filter((r) => r === "install-script")).toHaveLength(1);
  });

  it("checks optional dependencies like the others", async () => {
    npmServer({ dependencies: { left: "^1.0.0" }, optionalDependencies: { native: "^2.0.0" } });
    net.npm.left = dep("1.2.0");
    net.npm.native = dep("2.1.0", true);
    const v = await vetMcp("io.github.acme/srv");
    expect(v.staticFindings.filter((f) => f.rule === "dependency-install-script").map((f) => f.message)).toEqual(["Dependency native@2.1.0 runs install scripts"]);
    expect(net.osvQueried).toEqual(["srv", "left", "native"]);
  });

  it("blocks on dependencies that do not come from the registry", async () => {
    npmServer({ dependencies: { a: "git+https://github.com/x/a.git", b: "https://evil.example/b.tgz", c: "github:x/c", d: "x/d", e: "file:../e", ok: "latest" } });
    net.npm.ok = dep("3.0.0");
    const v = await vetMcp("io.github.acme/srv");
    const found = v.staticFindings.filter((f) => f.rule === "dependency-not-from-registry");
    expect(found.map((f) => f.excerpt?.split(":")[0])).toEqual(["a", "b", "c", "d", "e"]);
    expect(found.every((f) => f.severity === "high")).toBe(true);
    expect(v.verdict).toBe("block");
    expect(net.osvQueried).toEqual(["srv", "ok"]);
  });

  it("resolves an alias to the package npm really installs, and a dist-tag to its version", async () => {
    net.npm["@real/pkg"] = dep("4.5.6", true);
    net.npm.tagged = { "dist-tags": { latest: "1.0.0", next: "2.0.0-rc.1" }, versions: { "1.0.0": {}, "2.0.0-rc.1": {} } };
    expect(await resolveNpmDeps({ harmless: "npm:@real/pkg@^4.0.0", bare: "npm:tagged", tagged: "next", gitAlias: "npm:x@github:y/z" })).toEqual([
      { name: "@real/pkg", range: "^4.0.0", version: "4.5.6", hasInstallScript: true },
      { name: "tagged", range: "*", version: "1.0.0", hasInstallScript: false },
      { name: "tagged", range: "next", version: "2.0.0-rc.1", hasInstallScript: false },
      { name: "x", range: "github:y/z", nonRegistry: true },
    ]);
  });

  it("says so when there are more dependencies than it checks", async () => {
    npmServer({ dependencies: Object.fromEntries(Array.from({ length: 65 }, (_, i) => [`d${i}`, "^1.0.0"])) });
    for (let i = 0; i < 65; i++) net.npm[`d${i}`] = dep("1.0.0");
    const v = await vetMcp("io.github.acme/srv");
    expect(v.verdict).toBe("review");
    expect(v.reasons).toContain("5 direct dependencies past the first 60 were not checked.");
    expect(v.provenance.notes).toContain("Only the first 60 of 65 direct dependencies were checked.");
  });
});

describe("OSV", () => {
  const pkgs = [
    { ecosystem: "npm" as const, name: "a", version: "1.0.0", via: "package.json" },
    { ecosystem: "npm" as const, name: "b", version: "2.0.0", via: "dependency b" },
    { ecosystem: "npm" as const, name: "c", version: "3.0.0", via: "dependency c" },
  ];

  it("grades malware critical and every other advisory medium, in one request", async () => {
    net.osv = () => ({ results: [{ vulns: [{ id: "GHSA-1" }, { id: "CVE-2" }] }, { vulns: [{ id: "MAL-2026-1" }] }, { next_page_token: "more" }] });
    const { findings, error } = await osvFindings(pkgs);
    expect(error).toBeUndefined();
    expect(findings.map((f) => [f.rule, f.severity, f.file])).toEqual([
      ["known-vulnerability", "medium", "package.json"],
      ["known-malicious-package", "critical", "dependency b"],
      ["advisories-not-all-read", "medium", "dependency c"],
    ]);
    expect(net.calls).toEqual(["https://api.osv.dev/v1/querybatch"]);
  });

  it("returns an error when the lookup fails or answers for the wrong number of packages", async () => {
    net.osv = () => {
      throw new Error("HTTP 503");
    };
    expect((await osvFindings(pkgs)).error).toMatch(/^OSV lookup failed, so known malware and vulnerabilities were not checked: HTTP 503/);
    net.osv = () => ({ results: [{}] });
    expect((await osvFindings(pkgs)).error).toMatch(/unexpected response/);
  });

  it("an outage keeps an otherwise clean package out of allow", async () => {
    npmServer();
    net.osv = () => {
      throw new Error("HTTP 503");
    };
    const v = await vetMcp("io.github.acme/srv");
    expect(v.staticFindings).toEqual([]);
    expect(v.verdict).toBe("review");
    expect(v.reasons.join(" ")).toMatch(/OSV lookup failed/);
  });
});
