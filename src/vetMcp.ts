import { createHash } from "node:crypto";
import { sanitize } from "./sanitize.js";
import { llmReview } from "./scan/llm.js";
import { capFinding, scanFiles } from "./scan/rules.js";
import { repoProvenance } from "./sources/github.js";
import { getMcpServer, type McpPackage, type McpRemote, type McpServerEntry } from "./sources/mcpRegistry.js";
import { npmTarballFiles, npmVersion, npmWeeklyDownloads, pypiDepNames, pypiFiles, pypiVersion, resolveNpmDeps } from "./sources/packages.js";
import { osvFindings, osvMalicious } from "./sources/osv.js";
import { planFindings } from "./planSafety.js";
import { probeRemote } from "./sources/remoteProbe.js";
import { decide } from "./verdict.js";
import { loadReusableVet, saveVet } from "./vetCache.js";
import type { Finding, LlmReview, McpInstallPlan, Provenance, VetResult } from "./types.js";

// Lifecycle scripts that run when a *published* package is installed (prepare does not).
const INSTALL_SCRIPTS = ["preinstall", "install", "postinstall"];
const REVIEW_EXT = /\.(m?[jt]s|cjs|py|json|md|toml|cfg)$/i;
const SKIP_DIRS = /(^|\/)(test|tests|__tests__|examples?|docs?|\.github)\//i;
const MAX_DEPS = 60;

export interface VetMcpOptions {
  version?: string;
  /** Which distribution to vet and install. Default: first npm package, else pypi, else oci, else remote. */
  prefer?: "package" | "remote";
  /** Connect to a remote server to list its tools (read-only). Default true. */
  probeRemote?: boolean;
  /** Run the model review again even if one is cached for the same package files. */
  refresh?: boolean;
}

/**
 * A package's registry lookups (versions, dependencies, advisories) and the scan
 * run on every call, because their answers change after a version is published.
 * The model review does not: it is reused for the same package file, under the
 * policy in vetCache's isReusable. Remote servers are never reused; they can change at any time.
 */
export async function vetMcp(name: string, opts: VetMcpOptions = {}): Promise<VetResult> {
  const entry = await getMcpServer(name, opts.version);
  const findings: Finding[] = [];
  const reviewReasons: string[] = [];
  const notes: string[] = [];
  let files: { path: string; content: Buffer; executable: boolean }[] = [];
  let skipped: { path: string; reason: string }[] = [];
  let hasCode = false;
  let pin = entry.version;
  let contentHash = "";
  let plan: McpInstallPlan | undefined;
  /** Cache id naming the distribution and the exact bytes that were scanned. Set for npm and PyPI packages only. */
  let reviewId: string | undefined;
  const reviewIdFor = (dist: string, sha256: string) => [entry.name, dist, sha256, entry.description ?? ""].join("\0");

  if (entry.status && entry.status !== "active") {
    findings.push({ rule: "registry-status", severity: "medium", file: "registry", message: `Registry status is "${sanitize(entry.status, 20)}"` });
  }
  notes.push(...namespaceNotes(entry));

  const pkg = pickPackage(entry.packages ?? []);
  const remote = entry.remotes?.[0];
  const useRemote = (opts.prefer === "remote" && remote) || (!pkg && remote);

  if (!useRemote && pkg) {
    hasCode = true;
    if (pkg.registryType === "npm") {
      const { info, publishedAt, history } = await npmVersion(pkg.identifier, pkg.version);
      pin = info.version;
      contentHash = info.dist.integrity ?? "";
      if (info.deprecated) findings.push({ rule: "deprecated", severity: "medium", file: "package.json", message: `Package version is deprecated: ${sanitize(info.deprecated, 120)}` });
      findings.push(...newReleaseFindings(info.version, publishedAt, "npm", notes));
      if (!info.dist.attestations && history.lastWithProvenance) {
        findings.push({ rule: "provenance-dropped", severity: "medium", file: "npm", message: `Version ${sanitize(info.version, 40)} was published without provenance, but ${sanitize(history.lastWithProvenance, 40)} had it` });
      }
      const [publisher, before] = [info._npmUser?.name, history.previous?.publisher];
      // Teams take turns publishing; only someone who never published this package before is news.
      if (publisher && before && publisher !== before && !history.publishers?.includes(publisher)) {
        findings.push({ rule: "publisher-changed", severity: "medium", file: "npm", message: `Published by ${sanitize(publisher, 60)}; the previous version (${sanitize(history.previous!.version, 40)}) was published by ${sanitize(before, 60)}, and ${sanitize(publisher, 60)} never published it before` });
      }
      const dl = await npmWeeklyDownloads(pkg.identifier);
      if (dl !== undefined) notes.push(`${dl} npm downloads last week.`);
      const repoUrl = typeof info.repository === "string" ? info.repository : info.repository?.url;
      if (entry.repository?.url && repoUrl && normalizeRepo(repoUrl) !== normalizeRepo(entry.repository.url)) {
        findings.push({ rule: "repo-mismatch", severity: "medium", file: "package.json", message: "npm package repository differs from the registry entry's repository" });
      }
      // Direct dependencies, optional and peer ones included (npm installs peers too, unless marked optional):
      // resolve, flag install scripts, and check package + deps against OSV.
      const own = { ...info.dependencies, ...info.optionalDependencies };
      const peers = Object.entries(info.peerDependencies ?? {}).filter(([k]) => !Object.hasOwn(own, k) && !info.peerDependenciesMeta?.[k]?.optional);
      const wanted = { ...own, ...Object.fromEntries(peers) };
      const deps = await resolveNpmDeps(wanted, MAX_DEPS);
      for (const d of deps.filter((d) => d.hasInstallScript)) {
        findings.push({ rule: "dependency-install-script", severity: "medium", file: "package.json", message: `Dependency ${d.name}@${d.version} runs install scripts` });
      }
      for (const d of deps.filter((d) => d.nonRegistry)) {
        // Filed under the dependency, not package.json: a model review that read package.json has not read what this points to.
        findings.push({ rule: "dependency-not-from-registry", severity: "high", file: `dependency ${sanitize(d.name, 80)}`, message: "Dependency comes from a git repository, URL or path instead of the npm registry, so it was not checked", excerpt: sanitize(`${d.name}: ${d.range}`, 120) });
      }
      const unresolved = deps.filter((d) => !d.version && !d.nonRegistry).length;
      const dropped = Object.keys(wanted).length - deps.length;
      if (dropped > 0) {
        notes.push(`Only the first ${deps.length} of ${deps.length + dropped} direct dependencies were checked.`);
        reviewReasons.push(`${dropped} direct dependencies past the first ${deps.length} were not checked.`);
      }
      if (deps.length) notes.push(`${deps.length} direct dependencies checked for install scripts and known vulnerabilities${unresolved ? ` (${unresolved} could not be resolved)` : ""}; transitive dependencies are not checked.`);
      const osv = await osvFindings([
        { ecosystem: "npm", name: info.name, version: info.version, via: "package.json" },
        ...deps.filter((d) => d.version).map((d) => ({ ecosystem: "npm" as const, name: d.name, version: d.version!, via: `dependency ${d.name}` })),
      ]);
      findings.push(...osv.findings);
      if (osv.error) reviewReasons.push(osv.error);

      const tar = await npmTarballFiles(info.dist.tarball, info.dist);
      reviewId = reviewIdFor(`npm:${pkg.identifier}@${info.version}`, tar.sha256);
      files = tar.files.filter((f) => !isBundledDep(f.path));
      skipped = tar.skipped;
      findings.push(...notScannedFindings(skipped, tar.files.filter((f) => isBundledDep(f.path)).map((f) => f.path)));
      // npm runs the scripts of the package.json inside the tarball, which need not match the registry's copy: report both.
      const scripts = { ...info.scripts, ...tarballScripts(files) };
      for (const [k, v] of Object.entries(scripts).filter(([k]) => INSTALL_SCRIPTS.includes(k))) {
        findings.push({ rule: "install-script", severity: "high", file: "package.json", message: `Runs an npm "${k}" script on install`, excerpt: sanitize(v, 120) });
      }
      // With a binding.gyp at the root and no install or preinstall script, npm runs "node-gyp rebuild" by itself.
      if ((info.gypfile || [...files, ...skipped].some((f) => f.path === "binding.gyp")) && !scripts.install && !scripts.preinstall) {
        findings.push({ rule: "native-build-on-install", severity: "medium", file: "binding.gyp", message: "Native build on install: the package has a binding.gyp, so npm runs node-gyp when installing it although no install script is declared" });
      }
      const scanned = scanFiles(files)
        .filter((f) => !(f.rule === "package-install-script" && f.file === "package.json")) // reported just above, precisely
        .map(adjustForPackage);
      findings.push(...scanned);
      plan = npmPlan(entry, pkg, info.version);
    } else if (pkg.registryType === "pypi") {
      const info = await pypiVersion(pkg.identifier, pkg.version);
      pin = info.version;
      contentHash = `pypi:${pkg.identifier}==${info.version}`;
      if (info.yanked) findings.push({ rule: "yanked", severity: "medium", file: "pypi", message: "This PyPI release was yanked" });
      findings.push(...newReleaseFindings(info.version, info.publishedAt, "pypi", notes));
      // The package at its version, and its direct dependencies by name only: their versions are not resolved, so only malware listings count.
      const depNames = pypiDepNames(info.requiresDist ?? []);
      const deps = depNames.slice(0, MAX_DEPS);
      if (depNames.length > deps.length) reviewReasons.push(`${depNames.length - deps.length} direct dependencies past the first ${deps.length} were not checked.`);
      const [osv, mal] = await Promise.all([
        osvFindings([{ ecosystem: "PyPI", name: pkg.identifier, version: info.version, via: "pypi" }]),
        osvMalicious(deps.map((name) => ({ ecosystem: "PyPI" as const, name, via: `dependency ${name}` }))),
      ]);
      findings.push(...osv.findings, ...mal.findings);
      reviewReasons.push(...new Set([osv.error, mal.error].filter((e): e is string => !!e)));
      if (deps.length) notes.push(`${deps.length} direct Python dependencies checked by name against known-malware listings; their versions, code and other advisories are not checked.`);
      if (info.dist) {
        try {
          const unpacked = await pypiFiles(info.dist);
          contentHash = `sha256:${info.dist.sha256}`;
          reviewId = reviewIdFor(`pypi:${pkg.identifier}@${info.version}`, info.dist.sha256!);
          files = unpacked.files;
          skipped = unpacked.skipped;
          findings.push(...notScannedFindings(skipped));
          findings.push(...scanFiles(files).map(adjustForPackage));
          notes.push(`Scanned the ${info.dist.kind}, verified against the sha256 PyPI publishes.`);
          if (info.platformWheels) reviewReasons.push(`This release has platform-specific wheels and no pure-Python one: ${info.dist.kind === "sdist" ? "the source distribution" : "one of them"} was scanned, which may not be the file installed on your machine.`);
        } catch (e) {
          reviewReasons.push(`Could not scan the PyPI distribution: ${sanitize((e as Error).message, 120)}`);
        }
      } else {
        reviewReasons.push("No PyPI distribution file to scan.");
      }
      plan = pypiPlan(entry, pkg, info.version);
    } else if (pkg.registryType === "oci") {
      pin = pkg.version ?? entry.version;
      contentHash = `oci:${pkg.identifier}:${pin}`;
      reviewReasons.push("Container image contents are not scanned. Prefer images pinned by digest from a publisher you trust.");
      plan = ociPlan(entry, pkg, pin);
    } else {
      reviewReasons.push(`Package type "${sanitize(pkg.registryType, 20)}" is not supported for scanning.`);
    }
  } else if (remote) {
    const res = await remoteVet(entry, remote, opts.probeRemote !== false);
    findings.push(...res.findings);
    reviewReasons.push(...res.reviewReasons);
    files = res.files;
    contentHash = res.contentHash;
    plan = res.plan;
  } else {
    throw new Error(`Registry entry ${name} has neither packages nor remotes`);
  }

  // Registry-supplied strings must reach the client config as inert text only; otherwise there is no plan to install.
  const planIssues = plan ? planFindings(plan) : [];
  findings.push(...planIssues);
  if (planIssues.some((f) => f.rule === "config-injection")) plan = undefined;

  const provenance: Provenance = await repoProvenanceFor(entry);
  provenance.notes.push(...notes);

  const reviewFiles = files
    .filter((f) => REVIEW_EXT.test(f.path) && !SKIP_DIRS.test(f.path) && !/\.min\.js$|\.map$/.test(f.path))
    .sort((a, b) => priority(a.path) - priority(b.path));
  const cached = reviewId && !opts.refresh ? await loadReusableVet("mcp", reviewId, pin) : undefined;
  if (cached) provenance.notes.push(`Model review reused from the vet of the same package file on ${cached.vettedAt.slice(0, 10)}.`);
  const llm: LlmReview = cached
    ? { ...cached.llm, findings: cached.staticFindings.filter((f) => f.rule.startsWith("llm:")) }
    : files.length
      ? await llmReview({ kind: "mcp", name: entry.name, description: entry.description ?? "", files: reviewFiles })
      : { status: "skipped" as const, reason: "No source or tool descriptions available to review." };

  const { verdict, risk, reasons } = decide({
    staticFindings: findings,
    llm,
    partnerAudits: [],
    hasCode,
    codeFiles: reviewFiles.map((f) => f.path).filter((p) => /\.(m?[jt]s|cjs|py)$/i.test(p)),
    reviewReasons,
    // Package source only. Remote servers have tool descriptions (markdown), which never downgrade anyway.
    reviewMayDowngradeStatic: true,
    omittedDocsAreInert: hasCode, // true for packages only; remote tool descriptions are what the agent loads
  });

  const result: VetResult = {
    kind: "mcp",
    id: entry.name,
    source: pkg && !useRemote ? `${pkg.registryType}:${pkg.identifier}` : `remote:${remote?.url ?? ""}`,
    path: "",
    sha: pin,
    contentHash: contentHash || "sha256:" + createHash("sha256").update(JSON.stringify(entry)).digest("hex"),
    name: sanitize(entry.name, 120),
    description: sanitize(entry.description, 600),
    verdict,
    risk,
    reasons,
    staticFindings: [...findings, ...(llm.findings ?? [])],
    llm: { ...llm, findings: undefined },
    partnerAudits: [],
    provenance,
    files: files.slice(0, 200).map((f) => ({ path: f.path, size: f.content.length, executable: f.executable })),
    skipped,
    registryVersion: entry.version,
    mcpInstall: plan,
    vettedAt: new Date().toISOString(),
  };
  await saveVet(result);
  if (reviewId && !cached) await saveVet(result, reviewId);
  return result;
}

/** A note for a release under a week old, and a finding for one under 72 hours: most malicious releases are caught and removed within days. */
function newReleaseFindings(version: string, publishedAt: string | undefined, file: string, notes: string[]): Finding[] {
  const age = publishedAt ? Date.now() - Date.parse(publishedAt) : NaN;
  if (age < 7 * 86_400_000) notes.push(`Version ${version} was published less than 7 days ago.`);
  if (!(age < 72 * 3_600_000)) return [];
  return [{ rule: "very-new-release", severity: "medium", file, message: `Very new release: version ${sanitize(version, 40)} was published less than 72 hours ago, and most malicious releases are caught within days` }];
}

async function remoteVet(entry: McpServerEntry, remote: McpRemote, probe: boolean) {
  const findings: Finding[] = [];
  const reviewReasons = ["Remote server: its behavior and tool descriptions can change after vetting without a new version."];
  let files: { path: string; content: Buffer; executable: boolean }[] = [];
  let contentHash = "";

  if (!remote.url.startsWith("https://")) {
    findings.push({ rule: "insecure-transport", severity: "high", file: "registry", message: "Remote server does not use https" });
  }
  if (probe) {
    const res = await probeRemote(remote.url, remote.type);
    if (res.status === "ok") {
      // Everything the server puts in the agent's context is instruction text: scan it like markdown.
      // Each value goes on its own lines, unescaped, under the key it came from.
      const leaves = (v: unknown, at: string): string[] =>
        v && typeof v === "object" ? Object.entries(v).flatMap(([k, x]) => leaves(x, at ? `${at}.${k}` : k)) : [`${at}:\n${String(v)}`];
      files = res.tools.map((t) => ({
        path: `tools/${t.name.replace(/[^\w.-]/g, "_")}.md`,
        content: Buffer.from(`# ${t.name}\n\n${leaves(t, "").join("\n\n")}`),
        executable: false,
      }));
      if (res.instructions) files.unshift({ path: "server-instructions.md", content: Buffer.from(res.instructions), executable: false });
      findings.push(...scanFiles(files));
      contentHash = "sha256:" + createHash("sha256").update(JSON.stringify([res.instructions, res.tools])).digest("hex");
      if (res.truncated) reviewReasons.push(`Tool list is longer than the probe reads: only the first ${res.tools.length} tools were inspected.`);
      if (res.tools.length > 60) findings.push({ rule: "many-tools", severity: "low", file: "tools", message: `Exposes ${res.tools.length} tools (context cost)` });
    } else {
      reviewReasons.push(`Tool descriptions not inspected: ${res.reason}`);
    }
  } else {
    reviewReasons.push("Tool descriptions not inspected (probe disabled).");
  }

  const headers = (remote.headers ?? []).map((h) => ({ name: sanitize(h.name, 80), secret: !!h.isSecret, description: sanitize(h.description, 200) }));
  // Prefixed so a server can never name a variable your shell already holds (e.g. "anthropic" + "Api-Key").
  const envName = (h: string) => `MCP_${serverName(entry).toUpperCase().replace(/[^A-Z0-9]/g, "_")}_${h.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`;
  const plan: McpInstallPlan = {
    serverName: serverName(entry),
    config: {
      type: remote.type === "sse" ? "sse" : "http",
      url: remote.url,
      ...(headers.length ? { headers: Object.fromEntries(headers.map((h) => [h.name, `\${${envName(h.name)}}`])) } : {}),
    },
    requiredEnv: headers.map((h) => ({ name: envName(h.name), secret: h.secret, description: `Value for header ${h.name}. ${h.description}` })),
  };
  return { findings, reviewReasons, files, contentHash, plan };
}

const isBundledDep = (path: string) => path.includes("node_modules/");
const DOC_EXT = /\.(md|mdx|markdown|txt)$/i;
/** Reasons that only mean "too big / too many", as opposed to an entry that is odd in itself (link, traversal, encrypted). */
const SIZE_REASON = /^(file larger than|file too large|file count limit|total size limit)/;
const MAX_NOT_SCANNED = 25;

/**
 * Package files that were neither scanned nor shown to the model review must
 * show up in the verdict: each becomes a medium `not-scanned` finding, which
 * forces at least "review". Otherwise a server could keep its real code in one
 * oversized bundle, behind a link, or past the file limit and still come out "allow".
 *
 * Only a documentation file (by extension) left out for size or count is capped,
 * as adjustForPackage caps findings in docs. Nothing else is: not skipped code,
 * not files under tests/ or docs/ (unlike a scanned file, nobody saw what is in
 * them), and not a link, traversal or unreadable entry whatever its name.
 *
 * `bundled` lists files under node_modules/ (npm bundledDependencies), which
 * ship inside the package and run with it but are left out of the scan.
 */
export function notScannedFindings(skipped: { path: string; reason: string }[], bundled: string[] = []): Finding[] {
  const out: Finding[] = [];
  const bundledSkipped = skipped.filter((s) => isBundledDep(s.path));
  const bundledCount = bundled.length + bundledSkipped.length;
  if (bundledCount) {
    out.push({
      rule: "bundled-deps-not-scanned",
      severity: "medium",
      file: "node_modules/",
      message: `Not scanned: ${bundledCount} file(s) of bundled dependencies under node_modules/, which ship inside the package and run with it, e.g. ${sanitize(bundled[0] ?? bundledSkipped[0]!.path, 120)}`,
    });
  }
  const each = skipped
    .filter((s) => !isBundledDep(s.path))
    .map((s): Finding => {
      const f: Finding = { rule: "not-scanned", severity: "medium", file: sanitize(s.path, 200), message: `Not scanned: ${sanitize(s.reason, 80)}` };
      return DOC_EXT.test(s.path) && SIZE_REASON.test(s.reason) ? capFinding(f, "package documentation") : f;
    })
    .sort((a, b) => Number(b.severity === "medium") - Number(a.severity === "medium")); // uncapped first, so the limit below never hides them behind docs
  out.push(...each.slice(0, MAX_NOT_SCANNED));
  const rest = each.slice(MAX_NOT_SCANNED);
  if (rest.length) {
    const uncapped = rest.filter((f) => f.severity === "medium").length;
    out.push({
      rule: "not-scanned",
      severity: uncapped ? "medium" : "low",
      file: "(package)",
      message: `Not scanned: ${rest.length} more file(s), ${uncapped ? `${uncapped} of them not documentation` : "all documentation"}`,
    });
  }
  return out;
}

/**
 * In an MCP *package*, markdown is human documentation that the agent never
 * loads (unlike a skill, whose markdown is the agent's instructions), so doc
 * findings are capped. What reaches the agent is the tool descriptions in code,
 * which keep full severity.
 */
export function adjustForPackage(f: Finding): Finding {
  if (/\.(md|mdx|markdown|txt)$/i.test(f.file) || /^(tests?|__tests__|docs?|examples?)\//.test(f.file)) return capFinding(f, "package documentation or tests");
  // API-wrapper servers routinely read a token and call an API; keep it visible, not blocking.
  if (f.rule === "possible-exfiltration") {
    return { ...f, severity: "medium", message: `${f.message} (common for API servers; check the destination)` };
  }
  return f;
}

function tarballScripts(files: { path: string; content: Buffer }[]): Record<string, string> {
  try {
    const scripts: unknown = JSON.parse(files.find((f) => f.path === "package.json")?.content.toString("utf8") ?? "{}").scripts;
    return scripts && typeof scripts === "object" ? (scripts as Record<string, string>) : {};
  } catch {
    return {};
  }
}

function pickPackage(pkgs: McpPackage[]): McpPackage | undefined {
  return pkgs.find((p) => p.registryType === "npm") ?? pkgs.find((p) => p.registryType === "pypi") ?? pkgs.find((p) => p.registryType === "oci") ?? pkgs[0];
}

function envPlan(pkg: McpPackage) {
  const req = (pkg.environmentVariables ?? []).map((e) => ({ name: sanitize(e.name, 80), secret: !!e.isSecret, description: sanitize(e.description, 200) }));
  const env = Object.fromEntries(req.filter((e) => /^[A-Z_][A-Z0-9_]*$/i.test(e.name)).map((e) => [e.name, `\${${e.name}}`]));
  return { req, env };
}

function npmPlan(entry: McpServerEntry, pkg: McpPackage, version: string): McpInstallPlan {
  const { req, env } = envPlan(pkg);
  return {
    serverName: serverName(entry),
    config: { command: "npx", args: ["-y", `${pkg.identifier}@${version}`], ...(Object.keys(env).length ? { env } : {}) },
    requiredEnv: req,
  };
}

function pypiPlan(entry: McpServerEntry, pkg: McpPackage, version: string): McpInstallPlan {
  const { req, env } = envPlan(pkg);
  return {
    serverName: serverName(entry),
    config: { command: "uvx", args: [`${pkg.identifier}==${version}`], ...(Object.keys(env).length ? { env } : {}) },
    requiredEnv: req,
  };
}

function ociPlan(entry: McpServerEntry, pkg: McpPackage, tag: string): McpInstallPlan {
  const { req, env } = envPlan(pkg);
  const image = pkg.identifier.includes(":") || pkg.identifier.includes("@") ? pkg.identifier : `${pkg.identifier}:${tag}`;
  return {
    serverName: serverName(entry),
    config: {
      command: "docker",
      args: ["run", "-i", "--rm", ...Object.keys(env).flatMap((k) => ["-e", k]), image],
      ...(Object.keys(env).length ? { env } : {}),
    },
    requiredEnv: req,
  };
}

export function serverName(entry: { name: string }): string {
  const last = entry.name.split("/").pop() ?? entry.name;
  return last.replace(/[^A-Za-z0-9_-]/g, "-").slice(0, 60) || "mcp-server";
}

function namespaceNotes(entry: McpServerEntry): string[] {
  const [ns] = entry.name.split("/");
  if (!ns) return [];
  if (/^io\.github\./.test(ns)) return [`Registry namespace ${sanitize(ns, 80)} is tied to a GitHub account.`];
  return [`Registry namespace ${sanitize(ns, 80)} is tied to a domain (reverse-DNS).`];
}

async function repoProvenanceFor(entry: McpServerEntry): Promise<Provenance> {
  const m = entry.repository?.url?.match(/github\.com\/([^/]+)\/([^/#?]+?)(\.git)?(?:[/#?]|$)/);
  if (!m) return { notes: entry.repository?.url ? [] : ["No source repository listed."] };
  return repoProvenance(m[1]!, m[2]!);
}

function normalizeRepo(u: string): string {
  return u.toLowerCase().replace(/^git\+/, "").replace(/^git:\/\//, "https://").replace(/\.git$/, "").replace(/\/$/, "").replace(/^ssh:\/\/git@/, "https://");
}

function priority(p: string): number {
  if (p === "package.json") return 0;
  if (/readme/i.test(p)) return 1;
  if (/(^|\/)(src|lib|dist|build)\/.*(tool|index|server)/i.test(p)) return 2;
  if (/\.(m?[jt]s|cjs|py)$/.test(p)) return 3;
  return 4;
}
