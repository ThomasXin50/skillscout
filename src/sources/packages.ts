import { createHash, timingSafeEqual } from "node:crypto";
import { gunzipSync, inflateRawSync } from "node:zlib";
import semver from "semver";
import { getBytes, getJson } from "./http.js";

/**
 * Package-registry lookups for MCP servers distributed as packages.
 * Tarballs are read in memory (never written to disk, never executed).
 */

export interface NpmVersionInfo {
  name: string;
  version: string;
  scripts?: Record<string, string>;
  repository?: { url?: string } | string;
  deprecated?: string;
  bin?: Record<string, string> | string;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  peerDependenciesMeta?: Record<string, { optional?: boolean }>;
  /** Set by npm when the package has a binding.gyp at its root. */
  gypfile?: boolean;
  dist: { tarball: string; integrity?: string; shasum?: string; unpackedSize?: number; attestations?: unknown };
  _npmUser?: { name: string };
  maintainers?: { name: string }[];
}

/** What the versions published before the vetted one say about who publishes the package, and how. */
export interface NpmHistory {
  /** The version published just before this one, and who published it. */
  previous?: { version: string; publisher?: string };
  /** The most recent earlier version that was published with provenance. */
  lastWithProvenance?: string;
  /** Everyone who published an earlier version. */
  publishers?: string[];
}

export async function npmVersion(pkg: string, version?: string): Promise<{ info: NpmVersionInfo; publishedAt?: string; latest?: string; history: NpmHistory }> {
  const enc = pkg.startsWith("@") ? "@" + encodeURIComponent(pkg.slice(1)) : encodeURIComponent(pkg);
  const doc = await getJson<{
    "dist-tags": Record<string, string>;
    versions: Record<string, NpmVersionInfo>;
    time?: Record<string, string>;
  }>(`https://registry.npmjs.org/${enc}`);
  const v = version ?? doc["dist-tags"].latest;
  const info = v ? doc.versions[v] : undefined;
  if (!info) throw new Error(`npm package ${pkg}@${version ?? "latest"} not found`);
  // By publish time, not version order: a backport to an old line still follows the newest release.
  const at = (x: string) => Date.parse(doc.time?.[x] ?? "");
  const earlier = Object.keys(doc.versions)
    .filter((x) => at(x) < at(info.version))
    .sort((a, b) => at(b) - at(a));
  const history: NpmHistory = {
    previous: earlier[0] ? { version: earlier[0], publisher: doc.versions[earlier[0]]?._npmUser?.name } : undefined,
    lastWithProvenance: earlier.find((x) => doc.versions[x]?.dist?.attestations),
    publishers: [...new Set(earlier.map((x) => doc.versions[x]?._npmUser?.name).filter((n): n is string => !!n))],
  };
  return { info, publishedAt: doc.time?.[info.version], latest: doc["dist-tags"].latest, history };
}

export async function npmWeeklyDownloads(pkg: string): Promise<number | undefined> {
  try {
    const d = await getJson<{ downloads: number }>(`https://api.npmjs.org/downloads/point/last-week/${pkg.split("/").map(encodeURIComponent).join("/").replace(/^%40/, "@")}`, {}, 5000);
    return d.downloads;
  } catch {
    return undefined;
  }
}

export interface TarFile {
  path: string;
  content: Buffer;
  executable: boolean;
}

/** Hashes an npm integrity string may use, strongest first, with their digest sizes in bytes. */
const SRI_ALGORITHMS: [name: string, bytes: number][] = [
  ["sha512", 64],
  ["sha384", 48],
  ["sha256", 32],
  ["sha1", 20],
];

/**
 * The digests to check a tarball against, from the registry's `dist`: those of the strongest
 * hash in `integrity` (an SRI string: space-separated `<alg>-<base64>[?options]` entries),
 * else the sha1 hex `shasum` that old packages have instead. A value that is present but
 * unreadable is an error, never a reason to fall back to a weaker hash or to no check.
 */
export function npmExpectedDigests(dist: { integrity?: unknown; shasum?: unknown }): { algorithm: string; digests: Buffer[] } {
  if (dist.integrity !== undefined && dist.integrity !== null) {
    if (typeof dist.integrity !== "string" || !dist.integrity.trim()) throw new Error("the npm registry's integrity value for the tarball is malformed");
    const byAlgorithm = new Map<string, Buffer[]>();
    for (const entry of dist.integrity.trim().split(/\s+/)) {
      const m = /^([a-z0-9]+)-([A-Za-z0-9+/]+={0,2})(\?[\x21-\x7e]*)?$/.exec(entry);
      if (!m) throw new Error("the npm registry's integrity value for the tarball is malformed");
      const size = SRI_ALGORITHMS.find(([name]) => name === m[1])?.[1];
      if (size === undefined) continue; // a hash this tool does not know: left to the entries it does
      const digest = Buffer.from(m[2]!, "base64");
      // Exact size and canonical base64, so nothing but the full digest is ever compared.
      if (digest.length !== size || digest.toString("base64") !== m[2]) throw new Error(`the npm registry's ${m[1]} integrity value for the tarball is malformed`);
      byAlgorithm.set(m[1]!, [...(byAlgorithm.get(m[1]!) ?? []), digest]);
    }
    const algorithm = SRI_ALGORITHMS.find(([name]) => byAlgorithm.has(name))?.[0];
    if (!algorithm) throw new Error("the npm registry's integrity value for the tarball uses no supported hash");
    return { algorithm, digests: byAlgorithm.get(algorithm)! };
  }
  if (dist.shasum !== undefined && dist.shasum !== null) {
    if (typeof dist.shasum !== "string" || !/^[0-9a-f]{40}$/i.test(dist.shasum)) throw new Error("the npm registry's shasum for the tarball is malformed");
    return { algorithm: "sha1", digests: [Buffer.from(dist.shasum, "hex")] };
  }
  throw new Error("the npm registry lists no integrity hash or shasum for the tarball");
}

/**
 * Download an npm tarball and return its regular files (bounded).
 * The bytes must match the hash the registry publishes for the version (`dist` of its manifest), or nothing is unpacked.
 */
export async function npmTarballFiles(
  url: string,
  dist: { integrity?: string; shasum?: string },
  maxBytes = 8_000_000,
): Promise<{ files: TarFile[]; skipped: { path: string; reason: string }[]; sha256: string }> {
  const { algorithm, digests } = npmExpectedDigests(dist); // before the download: without a hash to check against, nothing is fetched
  const gz = await getBytes(url, {}, maxBytes, 30000);
  const actual = createHash(algorithm).update(gz).digest();
  if (!digests.some((d) => d.length === actual.length && timingSafeEqual(d, actual))) {
    throw new Error(`the downloaded npm tarball does not match the ${algorithm} the npm registry publishes for it; nothing was unpacked or scanned`);
  }
  return { ...readTar(gunzipSync(gz, { maxOutputLength: 50_000_000 })), sha256: createHash("sha256").update(gz).digest("hex") };
}

/** Minimal ustar/pax reader. Only regular files are returned; links and devices are reported. */
export function readTar(
  buf: Buffer,
  limits = { maxFiles: 2000, maxFileBytes: 1_000_000 },
  /** Strip the archive's first path component (sdists use "<name>-<version>/"). */
  stripFirst = false,
): { files: TarFile[]; skipped: { path: string; reason: string }[] } {
  const files: TarFile[] = [];
  const skipped: { path: string; reason: string }[] = [];
  let off = 0;
  let paxPath: string | undefined;
  while (off + 512 <= buf.length) {
    const h = buf.subarray(off, off + 512);
    if (h.every((b) => b === 0)) break;
    const str = (s: number, l: number) => h.subarray(s, s + l).toString("utf8").replace(/\0.*$/s, "");
    let name = str(0, 100);
    const prefix = str(345, 155);
    if (prefix) name = `${prefix}/${name}`;
    // Size is octal text, or (GNU) a big-endian number flagged by the top bit of the first byte.
    const octal = str(124, 12).trim();
    const size = h[124]! & 0x80 ? Number(BigInt("0x" + h.subarray(125, 136).toString("hex"))) : /^[0-7]*$/.test(octal) ? parseInt(octal || "0", 8) : NaN;
    const mode = parseInt(str(100, 8).trim() || "0", 8);
    const type = String.fromCharCode(h[156] || 48);
    const dataStart = off + 512;
    if (!(dataStart + size <= buf.length)) break; // unreadable size or cut-off data: reported below
    const data = buf.subarray(dataStart, dataStart + size);
    off = dataStart + Math.ceil(size / 512) * 512;

    if (type === "x") {
      const m = data.toString("utf8").match(/\d+ path=([^\n]*)\n/);
      paxPath = m?.[1];
      continue;
    }
    if (type === "g") continue;
    let path = (paxPath ?? name).replace(/^\.\//, "");
    path = stripFirst ? path.replace(/^[^/]+\//, "") : path.replace(/^package\//, "");
    paxPath = undefined;

    if (type === "5") continue; // directory
    if (type !== "0" && type !== "\0" && type !== "7") {
      skipped.push({ path, reason: `non-regular tar entry (type ${type})` });
      continue;
    }
    if (path.split("/").includes("..") || path.startsWith("/")) {
      skipped.push({ path, reason: "path traversal in archive" });
      continue;
    }
    if (files.length >= limits.maxFiles) {
      skipped.push({ path, reason: "file count limit" });
      continue;
    }
    if (size > limits.maxFileBytes) {
      skipped.push({ path, reason: `file larger than ${limits.maxFileBytes} bytes` });
      continue;
    }
    files.push({ path, content: Buffer.from(data), executable: (mode & 0o111) !== 0 });
  }
  // A real archive has only zero padding after the point where reading stopped. Anything else is content nobody looked at.
  if (buf.subarray(off).some((b) => b !== 0)) skipped.push({ path: "(archive)", reason: "archive not fully read" });
  return { files, skipped };
}

export interface PypiInfo {
  version: string;
  /**
   * Distribution file to scan: the pure-Python wheel (py3-none-any) when there is one,
   * since that is the file pip and uv install; else the sdist; else any wheel.
   */
  dist?: { url: string; kind: "sdist" | "wheel"; size: number; sha256?: string };
  /** The release has wheels but none is pure Python: what gets installed depends on the machine and is not the file scanned. */
  platformWheels?: boolean;
  /** Raw Requires-Dist lines of the release. */
  requiresDist?: string[];
  publishedAt?: string;
  homePage?: string;
  projectUrls?: Record<string, string>;
  yanked?: boolean;
}

export async function pypiVersion(pkg: string, version?: string): Promise<PypiInfo> {
  const url = version
    ? `https://pypi.org/pypi/${encodeURIComponent(pkg)}/${encodeURIComponent(version)}/json`
    : `https://pypi.org/pypi/${encodeURIComponent(pkg)}/json`;
  const d = await getJson<{
    info: { version: string; home_page?: string; project_urls?: Record<string, string>; yanked?: boolean; requires_dist?: string[] | null };
    urls: { upload_time_iso_8601?: string; packagetype: string; url: string; size: number; filename: string; digests?: { sha256?: string } }[];
  }>(url);
  const sdist = d.urls.find((u) => u.packagetype === "sdist" && /\.tar\.gz$/.test(u.filename));
  const wheels = d.urls.filter((u) => u.packagetype === "bdist_wheel");
  const pure = wheels.find((u) => /-(py2\.py3|py3)-none-any\.whl$/.test(u.filename));
  const file = pure ?? sdist ?? wheels[0];
  return {
    version: d.info.version,
    dist: file && { url: file.url, kind: file === sdist ? "sdist" : "wheel", size: file.size, sha256: file.digests?.sha256 },
    platformWheels: wheels.length > 0 && !pure,
    requiresDist: d.info.requires_dist ?? undefined,
    publishedAt: d.urls[0]?.upload_time_iso_8601,
    homePage: d.info.home_page,
    projectUrls: d.info.project_urls,
    yanked: d.info.yanked,
  };
}

/**
 * Names of the dependencies pip installs with the package itself, from its Requires-Dist lines.
 * Those that apply only to an extra (`; extra == "dev"`) are left out. Names are normalized as PyPI does.
 */
export function pypiDepNames(requiresDist: string[]): string[] {
  const names = requiresDist
    .filter((r) => !/;.*\bextra\b/.test(r))
    .map((r) => /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(r)?.[1]?.toLowerCase().replace(/[-_.]+/g, "-"))
    .filter((n): n is string => !!n);
  return [...new Set(names)];
}

/**
 * Download and unpack a PyPI distribution in memory (sdist .tar.gz or wheel .zip).
 * The bytes must match the sha256 PyPI publishes for the file, or nothing is unpacked.
 */
export async function pypiFiles(dist: { url: string; kind: "sdist" | "wheel"; sha256?: string }, maxBytes = 8_000_000) {
  if (!dist.url.startsWith("https://files.pythonhosted.org/")) throw new Error("Unexpected PyPI download host");
  if (!dist.sha256) throw new Error("PyPI lists no sha256 for the file");
  const buf = await getBytes(dist.url, {}, maxBytes, 30000);
  if (createHash("sha256").update(buf).digest("hex") !== dist.sha256.toLowerCase()) throw new Error("the downloaded file does not match the sha256 PyPI publishes for it");
  return dist.kind === "sdist" ? readTar(gunzipSync(buf, { maxOutputLength: 50_000_000 }), undefined, true) : readZip(buf);
}

/** Minimal ZIP reader (stored + deflate). Encrypted, zip64 and traversal entries are skipped and reported. */
export function readZip(buf: Buffer, limits = { maxFiles: 2000, maxFileBytes: 1_000_000 }): { files: TarFile[]; skipped: { path: string; reason: string }[] } {
  const files: TarFile[] = [];
  const skipped: { path: string; reason: string }[] = [];
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65_557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error("Not a zip archive");
  let off = buf.readUInt32LE(eocd + 16);
  // Walk the central directory by its stated size, as Python's zipfile does, not by the entry count.
  const end = off + buf.readUInt32LE(eocd + 12);
  while (off + 46 <= Math.min(end, eocd)) {
    if (buf.readUInt32LE(off) !== 0x02014b50) break;
    const flags = buf.readUInt16LE(off + 8);
    const method = buf.readUInt16LE(off + 10);
    const csize = buf.readUInt32LE(off + 20);
    const usize = buf.readUInt32LE(off + 24);
    const nameLen = buf.readUInt16LE(off + 28);
    const extraLen = buf.readUInt16LE(off + 30);
    const commentLen = buf.readUInt16LE(off + 32);
    const extAttr = buf.readUInt32LE(off + 38);
    const local = buf.readUInt32LE(off + 42);
    const path = buf.subarray(off + 46, off + 46 + nameLen).toString("utf8");
    off += 46 + nameLen + extraLen + commentLen;

    if (path.endsWith("/")) continue;
    if (path.split("/").includes("..") || path.startsWith("/")) skipped.push({ path, reason: "path traversal in archive" });
    else if (flags & 1) skipped.push({ path, reason: "encrypted entry" });
    else if (csize === 0xffffffff || usize === 0xffffffff) skipped.push({ path, reason: "zip64 entry not supported" });
    else if (files.length >= limits.maxFiles) skipped.push({ path, reason: "file count limit" });
    else if (usize > limits.maxFileBytes) skipped.push({ path, reason: `file larger than ${limits.maxFileBytes} bytes` });
    else if (method !== 0 && method !== 8) skipped.push({ path, reason: `unsupported compression ${method}` });
    else {
      const lname = buf.readUInt16LE(local + 26);
      const lextra = buf.readUInt16LE(local + 28);
      const start = local + 30 + lname + lextra;
      const raw = buf.subarray(start, start + csize);
      const content = method === 0 ? Buffer.from(raw) : inflateRawSync(raw, { maxOutputLength: limits.maxFileBytes + 1 });
      files.push({ path, content, executable: ((extAttr >>> 16) & 0o111) !== 0 });
    }
  }
  if (off !== end) skipped.push({ path: "(archive)", reason: "archive not fully read" });
  return { files, skipped };
}

export interface ResolvedDep {
  name: string;
  range: string;
  version?: string;
  hasInstallScript?: boolean;
  /** The spec is a git repository, URL or path: npm fetches it from somewhere this tool does not look. */
  nonRegistry?: boolean;
}

/**
 * Resolve direct dependencies to the versions npm would pick today, using the
 * abbreviated packument (which also says whether a version has install scripts).
 * Transitive dependencies are not resolved.
 */
export async function resolveNpmDeps(deps: Record<string, string>, max = 60): Promise<ResolvedDep[]> {
  const entries = Object.entries(deps).slice(0, max);
  return Promise.all(
    entries.map(async ([name, range]) => {
      // "alias": "npm:real-name@range" installs real-name.
      const alias = /^npm:(@?[^@]+)(?:@(.*))?$/.exec(range);
      if (alias) [name, range] = [alias[1]!, alias[2] ?? "*"];
      if (/[:/]/.test(range)) return { name, range, nonRegistry: true };
      try {
        const enc = name.startsWith("@") ? "@" + encodeURIComponent(name.slice(1)) : encodeURIComponent(name);
        const doc = await getJson<{ "dist-tags": Record<string, string>; versions: Record<string, { hasInstallScript?: boolean }> }>(
          `https://registry.npmjs.org/${enc}`,
          { headers: { accept: "application/vnd.npm.install-v1+json" } },
          10000,
        );
        const latest = doc["dist-tags"].latest;
        const tagged = Object.hasOwn(doc["dist-tags"], range) ? doc["dist-tags"][range] : undefined;
        const version = tagged ?? (latest && semver.satisfies(latest, range) ? latest : semver.maxSatisfying(Object.keys(doc.versions), range) ?? undefined);
        return { name, range, version, hasInstallScript: version ? Boolean(doc.versions[version]?.hasInstallScript) : undefined };
      } catch {
        return { name, range };
      }
    }),
  );
}
