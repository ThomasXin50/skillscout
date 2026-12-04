import { createHash } from "node:crypto";
import { mkdtemp, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

// Synthetic registries: no network. Every http call made by the code under test lands here.
const net = vi.hoisted(() => ({
  entry: {} as Record<string, unknown>,
  npm: {} as Record<string, unknown>,
  bytes: {} as Record<string, Buffer>,
  downloads: [] as string[],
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
    getJson: async (url: string, init: { body?: string } = {}) => {
      if (/\/v0\/servers\//.test(url)) return { server: net.entry };
      if (url === "https://api.osv.dev/v1/querybatch") return { results: (JSON.parse(init.body!) as { queries: unknown[] }).queries.map(() => ({})) };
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
  llmReview: async (input: { files: { path: string }[] }) => {
    net.llmCalls++;
    return { status: "ok", risk: "safe", reviewedFiles: input.files.map((f) => f.path) };
  },
}));

import { npmExpectedDigests, npmTarballFiles } from "../src/sources/packages.js";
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
const tgz = (indexJs: string) => gzipSync(Buffer.concat([tarEntry("package/package.json", JSON.stringify({ name: "srv", version: "1.0.0" })), tarEntry("package/index.js", indexJs), END]));

const URL = "https://registry.npmjs.org/srv/-/srv-1.0.0.tgz";
const GOOD = tgz("console.log(1)\n");
/** What a tampered mirror or CDN would serve instead: a valid tarball with other code in it. */
const SWAPPED = tgz("console.log(2)\n");

const sri = (alg: string, b: Buffer) => `${alg}-${createHash(alg).update(b).digest("base64")}`;
const sha1hex = (b: Buffer) => createHash("sha1").update(b).digest("hex");
const paths = (r: { files: { path: string }[] }) => r.files.map((f) => f.path);

/** Registry entry and npm manifest for "srv" 1.0.0 with the given `dist` hashes; the tarball URL serves `served`. */
function npmServer(dist: Record<string, unknown>, served: Buffer = GOOD) {
  net.entry = { name: "io.github.acme/srv", description: "Demo server.", version: "1.0.0", packages: [{ registryType: "npm", identifier: "srv", version: "1.0.0" }] };
  net.npm.srv = { "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": { name: "srv", version: "1.0.0", dist: { tarball: URL, ...dist } } } };
  net.bytes[URL] = served;
}

let cacheDir = "";
beforeAll(async () => {
  cacheDir = await mkdtemp(join(tmpdir(), "skillscout-v041-"));
  process.env.SKILLSCOUT_CACHE_DIR = cacheDir;
});
beforeEach(() => {
  net.entry = {};
  net.npm = {};
  net.bytes = { [URL]: GOOD };
  net.downloads = [];
  net.llmCalls = 0;
});

describe("npm tarball integrity", () => {
  it("unpacks a tarball that matches the registry's sha512", async () => {
    const r = await npmTarballFiles(URL, { integrity: sri("sha512", GOOD) });
    expect(paths(r)).toEqual(["package.json", "index.js"]);
    expect(r.sha256).toBe(createHash("sha256").update(GOOD).digest("hex"));
  });

  it("refuses a tarball that does not match the sha512, and unpacks nothing", async () => {
    net.bytes[URL] = SWAPPED;
    await expect(npmTarballFiles(URL, { integrity: sri("sha512", GOOD) })).rejects.toThrow("the downloaded npm tarball does not match the sha512 the npm registry publishes for it; nothing was unpacked or scanned");
  });

  it("checks the bytes before gunzipping them", async () => {
    // Not gzip at all: unpacking first would fail with a zlib error instead.
    net.bytes[URL] = Buffer.from("not a gzip stream");
    await expect(npmTarballFiles(URL, { integrity: sri("sha512", GOOD) })).rejects.toThrow(/does not match the sha512/);
  });

  it("a correct shasum does not rescue a wrong sha512", async () => {
    await expect(npmTarballFiles(URL, { integrity: sri("sha512", SWAPPED), shasum: sha1hex(GOOD) })).rejects.toThrow(/does not match the sha512/);
  });

  it("falls back to the sha1 shasum when there is no integrity value", async () => {
    expect(paths(await npmTarballFiles(URL, { shasum: sha1hex(GOOD) }))).toEqual(["package.json", "index.js"]);
    expect(paths(await npmTarballFiles(URL, { shasum: sha1hex(GOOD).toUpperCase() }))).toEqual(["package.json", "index.js"]);
    await expect(npmTarballFiles(URL, { shasum: sha1hex(SWAPPED) })).rejects.toThrow(/does not match the sha1 the npm registry publishes/);
  });

  it("uses the strongest hash of an integrity value with several entries", async () => {
    // The sha512 decides, wherever it stands; weaker entries are not consulted, right or wrong.
    const weakWrong = `${sri("sha1", SWAPPED)} ${sri("sha256", SWAPPED)}`;
    expect(paths(await npmTarballFiles(URL, { integrity: `${weakWrong} ${sri("sha512", GOOD)}` }))).toHaveLength(2);
    expect(paths(await npmTarballFiles(URL, { integrity: `${sri("sha512", GOOD)}\t${weakWrong}` }))).toHaveLength(2);
    await expect(npmTarballFiles(URL, { integrity: `${sri("sha1", GOOD)} ${sri("sha256", GOOD)} ${sri("sha512", SWAPPED)}` })).rejects.toThrow(/does not match the sha512/);
    // Without a sha512, the next strongest.
    expect(npmExpectedDigests({ integrity: `${sri("sha1", GOOD)} ${sri("sha384", GOOD)} ${sri("sha256", GOOD)}` }).algorithm).toBe("sha384");
    await expect(npmTarballFiles(URL, { integrity: `${sri("sha1", GOOD)} ${sri("sha256", SWAPPED)}` })).rejects.toThrow(/does not match the sha256/);
  });

  it("accepts any of several digests of the strongest hash, as SRI does", async () => {
    expect(paths(await npmTarballFiles(URL, { integrity: `${sri("sha512", SWAPPED)} ${sri("sha512", GOOD)}` }))).toHaveLength(2);
  });

  it("ignores options after '?' and entries with a hash it does not know", async () => {
    expect(paths(await npmTarballFiles(URL, { integrity: `${sri("sha512", GOOD)}?foo=bar` }))).toHaveLength(2);
    expect(paths(await npmTarballFiles(URL, { integrity: `sha3x-AAAA ${sri("sha512", GOOD)}` }))).toHaveLength(2);
    await expect(npmTarballFiles(URL, { integrity: `${sri("sha512", SWAPPED)}?foo=bar` })).rejects.toThrow(/does not match the sha512/);
  });

  it("rejects a malformed integrity value instead of skipping the check", async () => {
    const good = sri("sha512", GOOD);
    const malformed: unknown[] = [
      "",
      "   ",
      "sha512-x", // far too short for a sha512
      "sha512-", // no digest
      "sha512", // no separator
      good.slice(0, -4), // truncated digest
      good.replace("sha512-", "sha512-!"), // not base64
      good.replace("sha512-", "sha256-"), // a sha512 digest labelled sha256
      `${good} sha1-zz`, // one bad entry spoils the value, even next to a good one
      `${good} garbage`,
      createHash("sha512").update(GOOD).digest("hex"), // hex without an algorithm
      42,
      [good],
    ];
    for (const integrity of malformed) {
      // A valid shasum alongside must not be used as a way around it.
      await expect(npmTarballFiles(URL, { integrity: integrity as string, shasum: sha1hex(GOOD) }), JSON.stringify(integrity)).rejects.toThrow(/integrity value for the tarball is malformed/);
    }
    await expect(npmTarballFiles(URL, { integrity: "md5-1B2M2Y8AsgTpgAmY7PhCfg==" })).rejects.toThrow("the npm registry's integrity value for the tarball uses no supported hash");
    expect(net.downloads).toEqual([]);
  });

  it("rejects a malformed shasum", async () => {
    for (const shasum of ["", "abc", sha1hex(GOOD).slice(1), sha1hex(GOOD) + "0", "z".repeat(40), createHash("sha1").update(GOOD).digest("base64")]) {
      await expect(npmTarballFiles(URL, { shasum }), shasum).rejects.toThrow("the npm registry's shasum for the tarball is malformed");
    }
    expect(net.downloads).toEqual([]);
  });

  it("refuses to download when the registry lists neither integrity nor shasum", async () => {
    await expect(npmTarballFiles(URL, {})).rejects.toThrow("the npm registry lists no integrity hash or shasum for the tarball");
    expect(net.downloads).toEqual([]);
  });
});

describe("vetting an npm MCP server", () => {
  const saved = async () => (await readdir(cacheDir, { recursive: true })).length;

  it("passes when the tarball matches the registry's sha512", async () => {
    npmServer({ integrity: sri("sha512", GOOD) });
    const v = await vetMcp("io.github.acme/srv");
    expect(v.verdict).toBe("allow");
    expect(v.files.map((f) => f.path)).toEqual(["package.json", "index.js"]);
  });

  it("passes an old package that only has a matching shasum", async () => {
    npmServer({ shasum: sha1hex(GOOD) });
    expect((await vetMcp("io.github.acme/srv")).verdict).toBe("allow");
  });

  it("fails with the reason, and gives no verdict, when the tarball does not match", async () => {
    npmServer({ integrity: sri("sha512", GOOD) }, SWAPPED);
    const before = await saved();
    // The vet_mcp_server tool returns this message as its error; check_updates reports it as that item's "error" detail.
    await expect(vetMcp("io.github.acme/srv")).rejects.toThrow("the downloaded npm tarball does not match the sha512 the npm registry publishes for it; nothing was unpacked or scanned");
    expect(net.downloads).toEqual([URL]);
    expect(net.llmCalls).toBe(0); // nothing from the tarball reached the model review
    expect(await saved()).toBe(before); // and no result was cached for a later install to pick up
  });

  it("fails the same way when the registry lists no hash, or an unreadable one", async () => {
    npmServer({});
    await expect(vetMcp("io.github.acme/srv")).rejects.toThrow("the npm registry lists no integrity hash or shasum for the tarball");
    npmServer({ integrity: "sha512-x" });
    await expect(vetMcp("io.github.acme/srv")).rejects.toThrow("the npm registry's sha512 integrity value for the tarball is malformed");
    expect(net.downloads).toEqual([]);
    expect(net.llmCalls).toBe(0);
  });
});
