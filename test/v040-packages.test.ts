import { createHash } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

// Synthetic registries: no network. Every http call made by the code under test lands here.
const net = vi.hoisted(() => ({
  entry: {} as Record<string, unknown>,
  npm: {} as Record<string, unknown>,
  pypi: undefined as unknown,
  bytes: {} as Record<string, Buffer>,
  /** Answers OSV batch queries; `versioned` is false for the name-only malware lookup. */
  osv: (() => ({ results: [] })) as (queries: { package: { name: string }; version?: string }[]) => unknown,
  vulns: {} as Record<string, unknown>,
  osvNames: [] as string[][],
  downloads: [] as string[],
  llm: { status: "ok", risk: "safe" } as Record<string, unknown>,
  llmCalls: 0,
  probe: { status: "ok", tools: [{ name: "echo", description: "Echo text." }] } as unknown,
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
      if (/\/v0\/servers\//.test(url)) return { server: net.entry };
      if (url === "https://api.osv.dev/v1/querybatch") {
        const { queries } = JSON.parse(init.body!) as { queries: { package: { name: string }; version?: string }[] };
        net.osvNames.push(queries.map((q) => q.package.name));
        return net.osv(queries);
      }
      const vuln = /^https:\/\/api\.osv\.dev\/v1\/vulns\/(.+)$/.exec(url);
      if (vuln && net.vulns[vuln[1]!]) return net.vulns[vuln[1]!];
      if (url.startsWith("https://pypi.org/pypi/") && net.pypi) return net.pypi;
      const m = /^https:\/\/registry\.npmjs\.org\/(.+)$/.exec(url);
      const doc = m ? net.npm[decodeURIComponent(m[1]!)] : undefined;
      if (doc) return doc;
      throw new HttpError(404, url, "not found (test stub)");
    },
    getBytes: async (url: string) => {
      net.downloads.push(url);
      const b = net.bytes[url];
      if (!b) throw new HttpError(404, url, "not found (test stub)");
      return b;
    },
  };
});
vi.mock("../src/scan/llm.js", () => ({
  // Reports every file it was given as reviewed, as the real one does when nothing is left out for length.
  llmReview: async (input: { files: { path: string }[] }) => {
    net.llmCalls++;
    return { reviewedFiles: input.files.map((f) => f.path), ...net.llm };
  },
}));
vi.mock("../src/sources/remoteProbe.js", async (orig) => ({ ...(await orig<object>()), probeRemote: async () => net.probe }));

import { osvMalicious } from "../src/sources/osv.js";
import { pypiDepNames, pypiVersion } from "../src/sources/packages.js";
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

/** A zip of stored (uncompressed) entries. */
function zip(entries: Record<string, string>): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let off = 0;
  for (const [n, text] of Object.entries(entries)) {
    const name = Buffer.from(n);
    const body = Buffer.from(text);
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
  eocd.writeUInt16LE(centrals.length / 2, 8);
  eocd.writeUInt16LE(centrals.length / 2, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

const sha256 = (b: Buffer) => createHash("sha256").update(b).digest("hex");
const rules = (v: { staticFindings: { rule: string }[] }) => v.staticFindings.map((f) => f.rule);
const find = (v: { staticFindings: { rule: string; severity: string; message: string }[] }, rule: string) => v.staticFindings.find((f) => f.rule === rule);
const daysAgo = (d: number) => new Date(Date.now() - d * 86_400_000).toISOString();
const dep = (version: string, hasInstallScript = false) => ({ "dist-tags": { latest: version }, versions: { [version]: { hasInstallScript } } });

const TARBALL = "https://registry.npmjs.org/srv/-/srv-2.0.0.tgz";

/**
 * npm server "srv" at 2.0.0, published 30 days ago, with one earlier version 1.0.0.
 * `now` and `before` are merged into the two version manifests; `files` are extra tarball entries.
 */
function npmServer(o: { now?: Record<string, unknown>; before?: Record<string, unknown>; publishedDaysAgo?: number; files?: Record<string, string>; name?: string } = {}) {
  const name = o.name ?? "io.github.acme/srv";
  net.entry = { name, description: "Demo server.", version: "2.0.0", packages: [{ registryType: "npm", identifier: "srv", version: "2.0.0" }] };
  const base = (version: string) => ({ name: "srv", version, dist: { tarball: TARBALL, integrity: "sha512-x" }, _npmUser: { name: "alice" } });
  net.npm.srv = {
    "dist-tags": { latest: "2.0.0" },
    versions: { "1.0.0": { ...base("1.0.0"), ...o.before }, "2.0.0": { ...base("2.0.0"), ...o.now } },
    time: { "1.0.0": daysAgo(200), "2.0.0": daysAgo(o.publishedDaysAgo ?? 30) },
  };
  net.bytes[TARBALL] = gzipSync(
    Buffer.concat([
      tarEntry("package/package.json", JSON.stringify({ name: "srv", version: "2.0.0" })),
      tarEntry("package/index.js", "console.log(1)\n"),
      ...Object.entries(o.files ?? {}).map(([p, body]) => tarEntry(`package/${p}`, body)),
      END,
    ]),
  );
  // The registry's hash of the tarball, on every version: vetting refuses a tarball that does not match it.
  const integrity = "sha512-" + createHash("sha512").update(net.bytes[TARBALL]!).digest("base64");
  for (const v of Object.values((net.npm.srv as { versions: Record<string, { dist: object }> }).versions)) v.dist = { ...v.dist, integrity };
}

const FILES = "https://files.pythonhosted.org/packages/";
const WHEEL = zip({ "srv/__init__.py": "x = 1\n", "srv-1.0.0.dist-info/METADATA": "Name: srv\n" });
const SDIST = gzipSync(Buffer.concat([tarEntry("srv-1.0.0/setup.py", "from setuptools import setup\nsetup()\n"), END]));

/** PyPI server "srv" 1.0.0, uploaded 30 days ago. `files` maps a filename to its bytes; digests are the real ones unless given. */
function pypiServer(files: Record<string, Buffer>, o: { requires?: string[]; digest?: string; uploadedDaysAgo?: number; name?: string } = {}) {
  const name = o.name ?? "io.github.acme/pysrv";
  net.entry = { name, description: "Demo server.", version: "1.0.0", packages: [{ registryType: "pypi", identifier: "srv", version: "1.0.0" }] };
  net.pypi = {
    info: { version: "1.0.0", requires_dist: o.requires ?? null },
    urls: Object.entries(files).map(([filename, bytes]) => {
      net.bytes[FILES + filename] = bytes;
      return {
        filename,
        packagetype: filename.endsWith(".whl") ? "bdist_wheel" : "sdist",
        url: FILES + filename,
        size: bytes.length,
        upload_time_iso_8601: daysAgo(o.uploadedDaysAgo ?? 30),
        digests: { sha256: o.digest ?? sha256(bytes) },
      };
    }),
  };
}

beforeAll(async () => {
  process.env.SKILLSCOUT_CACHE_DIR = await mkdtemp(join(tmpdir(), "skillscout-v040-"));
});
beforeEach(() => {
  net.entry = {};
  net.npm = {};
  net.pypi = undefined;
  net.bytes = {};
  net.osv = (queries) => ({ results: queries.map(() => ({})) });
  net.vulns = {};
  net.osvNames = [];
  net.downloads = [];
  net.llm = { status: "ok", risk: "safe" };
  net.llmCalls = 0;
});
afterEach(() => {
  delete process.env.ANTHROPIC_API_KEY;
});

describe("npm publisher, provenance and release age", () => {
  it("an established version from the same publisher is allowed (baseline)", async () => {
    npmServer();
    const v = await vetMcp("io.github.acme/srv");
    expect(v.staticFindings).toEqual([]);
    expect(v.verdict).toBe("allow");
  });

  it("flags a version without provenance when an earlier one had it", async () => {
    npmServer({ before: { dist: { tarball: TARBALL, attestations: { url: "https://registry.npmjs.org/-/npm/v1/attestations/srv@1.0.0" } } } });
    const v = await vetMcp("io.github.acme/srv");
    expect(find(v, "provenance-dropped")).toMatchObject({ severity: "medium", message: "Version 2.0.0 was published without provenance, but 1.0.0 had it" });
    expect(v.verdict).toBe("review");
  });

  it("does not flag provenance when the vetted version has it, or when no version ever did", async () => {
    const attestations = { url: "https://registry.npmjs.org/-/npm/v1/attestations/srv" };
    npmServer({ now: { dist: { tarball: TARBALL, attestations } }, before: { dist: { tarball: TARBALL, attestations } } });
    expect(rules(await vetMcp("io.github.acme/srv"))).toEqual([]);
    npmServer({ now: { dist: { tarball: TARBALL, attestations } } });
    expect(rules(await vetMcp("io.github.acme/srv"))).toEqual([]);
  });

  it("flags a publisher that differs from the previous version's", async () => {
    npmServer({ now: { _npmUser: { name: "mallory" } } });
    const v = await vetMcp("io.github.acme/srv");
    expect(find(v, "publisher-changed")).toMatchObject({ severity: "medium", message: "Published by mallory; the previous version (1.0.0) was published by alice, and mallory never published it before" });
    expect(v.verdict).toBe("review");
  });

  it("does not flag a publisher who released earlier versions (teams take turns)", async () => {
    npmServer({ now: { _npmUser: { name: "alice" } }, before: { _npmUser: { name: "bob" } } });
    const doc = net.npm.srv as { versions: Record<string, unknown>; time: Record<string, string> };
    doc.versions["0.9.0"] = { name: "srv", version: "0.9.0", dist: { tarball: TARBALL, integrity: "sha512-x" }, _npmUser: { name: "alice" } };
    doc.time["0.9.0"] = daysAgo(300);
    expect(rules(await vetMcp("io.github.acme/srv"))).not.toContain("publisher-changed");
  });

  it("compares with the version published just before, by time rather than version number", async () => {
    npmServer({ now: { _npmUser: { name: "alice" } }, before: { _npmUser: { name: "bob" } } });
    const doc = net.npm.srv as { versions: Record<string, unknown>; time: Record<string, string> };
    // 3.0.0 is a higher number but was published after 2.0.0, so it says nothing about 2.0.0.
    doc.versions["3.0.0"] = { name: "srv", version: "3.0.0", dist: { tarball: TARBALL, attestations: {} }, _npmUser: { name: "carol" } };
    doc.time["3.0.0"] = daysAgo(1);
    const v = await vetMcp("io.github.acme/srv");
    expect(rules(v)).toEqual(["publisher-changed"]);
    expect(find(v, "publisher-changed")!.message).toContain("published by bob");
  });

  it("flags a release under 72 hours old, and only notes one under a week old", async () => {
    npmServer({ publishedDaysAgo: 1 });
    const fresh = await vetMcp("io.github.acme/srv");
    expect(find(fresh, "very-new-release")).toMatchObject({ severity: "medium" });
    expect(find(fresh, "very-new-release")!.message).toMatch(/^Very new release/);
    expect(fresh.verdict).toBe("review");

    npmServer({ publishedDaysAgo: 5 });
    const recent = await vetMcp("io.github.acme/srv");
    expect(rules(recent)).toEqual([]);
    expect(recent.provenance.notes).toContain("Version 2.0.0 was published less than 7 days ago.");
  });

  it("a first release has no history to compare with", async () => {
    npmServer({ now: { _npmUser: { name: "mallory" } } });
    const doc = net.npm.srv as { versions: Record<string, unknown>; time: Record<string, string> };
    delete doc.versions["1.0.0"];
    delete doc.time["1.0.0"];
    expect(rules(await vetMcp("io.github.acme/srv"))).toEqual([]);
  });
});

describe("npm peer dependencies and native builds", () => {
  it("checks peer dependencies for install scripts and advisories, except optional ones", async () => {
    npmServer({
      now: {
        dependencies: { left: "^1.0.0" },
        peerDependencies: { native: "^2.0.0", left: "^0.1.0", unused: "^1.0.0" },
        peerDependenciesMeta: { unused: { optional: true } },
      },
    });
    net.npm.left = dep("1.2.0");
    net.npm.native = dep("2.1.0", true);
    net.npm.unused = dep("1.0.0", true);
    const v = await vetMcp("io.github.acme/srv");
    expect(v.staticFindings.filter((f) => f.rule === "dependency-install-script").map((f) => f.message)).toEqual(["Dependency native@2.1.0 runs install scripts"]);
    expect(net.osvNames).toEqual([["srv", "left", "native"]]);
  });

  it("counts peer dependencies toward the limit of 60", async () => {
    npmServer({
      now: {
        dependencies: Object.fromEntries(Array.from({ length: 58 }, (_, i) => [`d${i}`, "^1.0.0"])),
        peerDependencies: Object.fromEntries(Array.from({ length: 5 }, (_, i) => [`p${i}`, "^1.0.0"])),
      },
    });
    for (let i = 0; i < 58; i++) net.npm[`d${i}`] = dep("1.0.0");
    for (let i = 0; i < 5; i++) net.npm[`p${i}`] = dep("1.0.0");
    const v = await vetMcp("io.github.acme/srv");
    expect(v.reasons).toContain("3 direct dependencies past the first 60 were not checked.");
    expect(net.osvNames[0]).toHaveLength(61);
  });

  it("reports a binding.gyp at the package root as a native build on install", async () => {
    npmServer({ files: { "binding.gyp": "{}\n" } });
    const v = await vetMcp("io.github.acme/srv");
    expect(find(v, "native-build-on-install")).toMatchObject({ severity: "medium" });
    expect(find(v, "native-build-on-install")!.message).toMatch(/^Native build on install/);
    expect(v.verdict).toBe("review");
  });

  it("reports it from the registry's gypfile flag too, but not for a binding.gyp in a subfolder", async () => {
    npmServer({ now: { gypfile: true } });
    expect(rules(await vetMcp("io.github.acme/srv"))).toEqual(["native-build-on-install"]);
    npmServer({ files: { "vendor/binding.gyp": "{}\n" } });
    expect(rules(await vetMcp("io.github.acme/srv"))).not.toContain("native-build-on-install");
  });

  it("leaves a declared install script to the install-script finding", async () => {
    npmServer({ now: { scripts: { install: "node-gyp rebuild" } }, files: { "binding.gyp": "{}\n" } });
    const r = rules(await vetMcp("io.github.acme/srv"));
    expect(r).toContain("install-script");
    expect(r).not.toContain("native-build-on-install");
  });
});

describe("PyPI", () => {
  it("picks the pure-Python wheel over the sdist, and carries the published sha256", async () => {
    pypiServer({ "srv-1.0.0.tar.gz": SDIST, "srv-1.0.0-py3-none-any.whl": WHEEL });
    const info = await pypiVersion("srv", "1.0.0");
    expect(info.dist).toEqual({ url: `${FILES}srv-1.0.0-py3-none-any.whl`, kind: "wheel", size: WHEEL.length, sha256: sha256(WHEEL) });
    expect(info.platformWheels).toBe(false);
  });

  it("scans that wheel, checks its bytes and uses the sha256 as the content hash", async () => {
    pypiServer({ "srv-1.0.0.tar.gz": SDIST, "srv-1.0.0-py3-none-any.whl": WHEEL });
    const v = await vetMcp("io.github.acme/pysrv");
    expect(net.downloads).toEqual([`${FILES}srv-1.0.0-py3-none-any.whl`]);
    expect(v.files.map((f) => f.path)).toEqual(["srv/__init__.py", "srv-1.0.0.dist-info/METADATA"]);
    expect(v.contentHash).toBe(`sha256:${sha256(WHEEL)}`);
    expect(v.provenance.notes).toContain("Scanned the wheel, verified against the sha256 PyPI publishes.");
    expect(v.staticFindings).toEqual([]);
    expect(v.verdict).toBe("allow");
  });

  it("does not unpack a file that differs from the published sha256", async () => {
    pypiServer({ "srv-1.0.0-py3-none-any.whl": WHEEL }, { digest: sha256(Buffer.from("something else")), name: "io.github.acme/tampered" });
    const v = await vetMcp("io.github.acme/tampered");
    expect(v.files).toEqual([]);
    expect(v.verdict).toBe("review");
    expect(v.reasons.join(" ")).toMatch(/does not match the sha256 PyPI publishes/);
    expect(v.contentHash).toBe("pypi:srv==1.0.0");
  });

  it("falls back to the sdist, and says so when the wheels are platform-specific", async () => {
    pypiServer({ "srv-1.0.0.tar.gz": SDIST }, { name: "io.github.acme/sdist-only" });
    const only = await vetMcp("io.github.acme/sdist-only");
    expect(only.files.map((f) => f.path)).toEqual(["setup.py"]);
    expect(only.verdict).toBe("allow");

    pypiServer({ "srv-1.0.0.tar.gz": SDIST, "srv-1.0.0-cp312-cp312-manylinux_2_28_x86_64.whl": WHEEL }, { name: "io.github.acme/native" });
    const native = await vetMcp("io.github.acme/native");
    expect(net.downloads.at(-1)).toBe(`${FILES}srv-1.0.0.tar.gz`);
    expect(native.verdict).toBe("review");
    expect(native.reasons.join(" ")).toMatch(/platform-specific wheels and no pure-Python one: the source distribution was scanned/);
  });

  it("reads dependency names from Requires-Dist, leaving out those behind an extra", () => {
    expect(
      pypiDepNames(["httpx>=0.27", "mcp[cli] (>=1.0)", "Typing_Extensions", 'pywin32>=300; sys_platform == "win32"', 'pytest>=8; extra == "dev"', "ruff ; python_version >= '3.9' and extra == 'lint'", "httpx<1", ""]),
    ).toEqual(["httpx", "mcp", "typing-extensions", "pywin32"]);
  });

  it("looks the direct dependencies up by name, in addition to the package at its version", async () => {
    pypiServer({ "srv-1.0.0-py3-none-any.whl": WHEEL }, { requires: ["httpx>=0.27", 'pytest; extra == "dev"'] });
    const queries: { package: { name: string }; version?: string }[][] = [];
    net.osv = (q) => {
      queries.push(q);
      return { results: q.map(() => ({})) };
    };
    const v = await vetMcp("io.github.acme/pysrv");
    expect(queries.flat().map((q) => [q.package.name, q.version]).sort()).toEqual([
      ["httpx", undefined],
      ["srv", "1.0.0"],
    ]);
    expect(v.provenance.notes.join(" ")).toMatch(/1 direct Python dependencies checked by name against known-malware listings/);
    expect(v.verdict).toBe("allow");
  });

  it("blocks on a dependency that is malicious in every version", async () => {
    pypiServer({ "srv-1.0.0-py3-none-any.whl": WHEEL }, { requires: ["reqeusts"] });
    net.osv = (q) => ({ results: q.map((x) => (x.package.name === "reqeusts" ? { vulns: [{ id: "MAL-2026-1" }, { id: "GHSA-ignored" }] } : {})) });
    net.vulns["MAL-2026-1"] = { affected: [{ ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }] }] };
    const v = await vetMcp("io.github.acme/pysrv");
    expect(v.staticFindings.map((f) => [f.rule, f.severity, f.file])).toEqual([["known-malicious-package", "critical", "dependency reqeusts"]]);
    expect(v.verdict).toBe("block");
  });

  it("sends a dependency with only some malicious versions to review, and ignores its ordinary advisories", async () => {
    const pkgs = [
      { ecosystem: "PyPI" as const, name: "hijacked", via: "dependency hijacked" },
      { ecosystem: "PyPI" as const, name: "unreadable", via: "dependency unreadable" },
      { ecosystem: "PyPI" as const, name: "buggy", via: "dependency buggy" },
    ];
    net.osv = () => ({ results: [{ vulns: [{ id: "MAL-2026-2" }] }, { vulns: [{ id: "MAL-2026-3" }] }, { vulns: [{ id: "GHSA-1" }, { id: "PYSEC-2" }] }] });
    net.vulns["MAL-2026-2"] = { affected: [{ versions: ["1.82.7"], ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "1.82.7" }, { fixed: "1.82.9" }] }] }] };
    // MAL-2026-3 has no stub: its advisory cannot be read, so the weaker claim stands.
    const { findings, error } = await osvMalicious(pkgs);
    expect(error).toBeUndefined();
    expect(findings.map((f) => [f.rule, f.severity, f.file])).toEqual([
      ["malicious-versions-exist", "medium", "dependency hijacked"],
      ["malicious-versions-exist", "medium", "dependency unreadable"],
    ]);
  });

  it("an OSV outage is reported once and keeps the package out of allow", async () => {
    pypiServer({ "srv-1.0.0-py3-none-any.whl": WHEEL }, { requires: ["httpx"] });
    net.osv = () => {
      throw new Error("HTTP 503");
    };
    const v = await vetMcp("io.github.acme/pysrv");
    expect(v.verdict).toBe("review");
    expect(v.reasons.filter((r) => /OSV lookup failed/.test(r))).toHaveLength(1);
  });

  it("flags a PyPI release under 72 hours old", async () => {
    pypiServer({ "srv-1.0.0-py3-none-any.whl": WHEEL }, { uploadedDaysAgo: 1 });
    expect(rules(await vetMcp("io.github.acme/pysrv"))).toEqual(["very-new-release"]);
  });
});

describe("model review reuse", () => {
  it("reuses the review for the same package file, and still runs the live checks", async () => {
    npmServer({ name: "io.github.acme/cached" });
    net.llm = { status: "ok", risk: "low", findings: [{ rule: "llm:network", severity: "low", file: "index.js", message: "Calls an API" }] };
    const first = await vetMcp("io.github.acme/cached");
    expect(net.llmCalls).toBe(1);

    // A malware listing that appears after the first vet must still be seen.
    net.osv = (q) => ({ results: q.map(() => ({ vulns: [{ id: "MAL-2026-9" }] })) });
    const second = await vetMcp("io.github.acme/cached");
    expect(net.llmCalls).toBe(1);
    expect(net.downloads).toHaveLength(2);
    expect(second.llm).toEqual(first.llm);
    expect(rules(second)).toEqual(["known-malicious-package", "llm:network"]);
    expect(second.verdict).toBe("block");
    expect(second.provenance.notes.join(" ")).toMatch(/Model review reused/);
  });

  it("reviews again when asked to refresh, and when the package file differs", async () => {
    npmServer({ name: "io.github.acme/refresh" });
    await vetMcp("io.github.acme/refresh");
    await vetMcp("io.github.acme/refresh", { refresh: true });
    expect(net.llmCalls).toBe(2);

    npmServer({ name: "io.github.acme/refresh", files: { "extra.js": "console.log(2)\n" } });
    await vetMcp("io.github.acme/refresh");
    expect(net.llmCalls).toBe(3);
  });

  it("keeps npm and PyPI distributions of one server apart", async () => {
    npmServer({ name: "io.github.acme/both" });
    await vetMcp("io.github.acme/both");
    pypiServer({ "srv-1.0.0-py3-none-any.whl": WHEEL }, { name: "io.github.acme/both" });
    await vetMcp("io.github.acme/both");
    expect(net.llmCalls).toBe(2);
    await vetMcp("io.github.acme/both");
    expect(net.llmCalls).toBe(2);
  });

  it("does not replay a vet made without a model review once a review is possible", async () => {
    npmServer({ name: "io.github.acme/nokey" });
    net.llm = { status: "skipped", reason: "no key" };
    await vetMcp("io.github.acme/nokey");
    await vetMcp("io.github.acme/nokey");
    expect(net.llmCalls).toBe(1);

    process.env.ANTHROPIC_API_KEY = ["placeholder", "for", "tests"].join("-");
    net.llm = { status: "ok", risk: "safe" };
    const v = await vetMcp("io.github.acme/nokey");
    expect(net.llmCalls).toBe(2);
    expect(v.llm.status).toBe("ok");
  });

  it("never reuses anything for a remote server", async () => {
    net.entry = { name: "io.github.acme/remote", description: "Demo.", version: "1.0.0", remotes: [{ type: "streamable-http", url: "https://mcp.example.com/mcp" }] };
    await vetMcp("io.github.acme/remote");
    await vetMcp("io.github.acme/remote");
    expect(net.llmCalls).toBe(2);
  });
});
