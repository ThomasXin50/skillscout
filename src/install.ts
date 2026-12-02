import { chmod, mkdir, readdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { dirname, join, resolve, sep } from "node:path";
import { fetchSkill, hashFiles } from "./fetchSkill.js";
import { lockfilePath, skillsDir, type Scope } from "./paths.js";
import { parseSkillRef, refId } from "./ref.js";
import { loadVet } from "./vetCache.js";
import { hasMcpServer, setMcpServer } from "./mcpConfig.js";
import { fetchPlugin, parsePluginRef, writePluginFiles } from "./vetPlugin.js";
import { userClaudeDir } from "./paths.js";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const exec = promisify(execFile);
const MARKETPLACE = "skillscout";
import type { LockEntry, Lockfile, VetResult } from "./types.js";

export interface InstallOptions {
  scope: Scope;
  projectDir: string;
  /** Required when the verdict is "review": the user has seen the findings and agreed. */
  acknowledgeRisk?: boolean;
  /** Required when the verdict is "block". Only when the user explicitly insists after reading the files. */
  force?: boolean;
}

function gate(v: VetResult, o: InstallOptions): void {
  if (v.verdict === "block" && !o.force) {
    throw new Error(
      `Refusing to install ${v.id}: verdict is BLOCK (${v.reasons.join(" ")}). ` +
        "Show the findings to the user. Only retry with force=true if the user explicitly insists after reviewing them.",
    );
  }
  if (v.verdict === "review" && !o.acknowledgeRisk && !o.force) {
    throw new Error(
      `${v.id} needs review (${v.reasons.join(" ")}). Show the findings to the user and retry with acknowledge_risk=true only after they approve.`,
    );
  }
}

export async function readLock(scope: Scope, projectDir: string): Promise<Lockfile> {
  try {
    const l = JSON.parse(await readFile(lockfilePath(scope, projectDir), "utf8")) as Lockfile;
    if (l.version === 1 && l.entries) return l;
  } catch {
    /* none yet */
  }
  return { version: 1, entries: {} };
}

async function writeLock(scope: Scope, projectDir: string, lock: Lockfile): Promise<void> {
  const p = lockfilePath(scope, projectDir);
  await mkdir(dirname(p), { recursive: true });
  const sorted: Lockfile = { version: 1, entries: Object.fromEntries(Object.entries(lock.entries).sort(([a], [b]) => a.localeCompare(b))) };
  await writeFile(p, JSON.stringify(sorted, null, 2) + "\n");
}

const SKILL_DIR_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/i;

export async function installSkill(refStr: string, sha: string, o: InstallOptions) {
  const ref = parseSkillRef(refStr);
  const id = refId(ref);
  const vet = await loadVet("skill", id, sha);
  if (!vet) throw new Error(`No vet result for ${id}@${sha}. Run vet_skill first and pass the sha it returns.`);
  gate(vet, o);

  // Re-fetch at the pinned commit and confirm we install exactly what was vetted.
  const fetched = await fetchSkill({ ...ref, ref: sha, path: vet.path });
  if (fetched.contentHash !== vet.contentHash) {
    throw new Error(`Content at ${sha} no longer matches the vetted content hash. Re-run vet_skill.`);
  }

  const dirName = SKILL_DIR_NAME.test(vet.name) ? vet.name : ref.skill;
  if (!SKILL_DIR_NAME.test(dirName)) throw new Error(`Unsafe skill directory name: ${dirName}`);
  const base = skillsDir(o.scope, o.projectDir);
  const dest = join(base, dirName);
  const key = `skill:${dirName}`;
  const lock = await readLock(o.scope, o.projectDir);

  const exists = await stat(dest).then(() => true, () => false);
  if (exists && !lock.entries[key]) {
    throw new Error(`${dest} already exists and is not managed by skillscout. Not overwriting it.`);
  }

  const tmp = join(base, `.${dirName}.skillscout-tmp-${process.pid}`);
  await rm(tmp, { recursive: true, force: true });
  for (const f of fetched.files) {
    const target = resolve(tmp, f.path);
    if (!target.startsWith(resolve(tmp) + sep)) throw new Error(`Path escapes skill directory: ${f.path}`);
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, f.content);
    await chmod(target, f.executable ? 0o755 : 0o644);
  }
  if (exists) await rm(dest, { recursive: true, force: true });
  await rename(tmp, dest);

  const entry: LockEntry = {
    kind: "skill",
    source: vet.source,
    path: vet.path,
    sha: vet.sha,
    contentHash: vet.contentHash,
    verdict: vet.verdict,
    risk: vet.risk,
    installedAt: new Date().toISOString(),
    ...(vet.verdict !== "allow" ? { acknowledgedRisk: true } : {}),
  };
  lock.entries[key] = entry;
  await writeLock(o.scope, o.projectDir, lock);
  return { installed: dest, name: dirName, sha: vet.sha, verdict: vet.verdict, lockfile: lockfilePath(o.scope, o.projectDir) };
}

export async function installMcp(name: string, version: string, o: InstallOptions & { serverName?: string }) {
  const vet = await loadVet("mcp", name, version);
  if (!vet?.mcpInstall) throw new Error(`No vet result for ${name}@${version}. Run vet_mcp_server first and pass the version it returns.`);
  gate(vet, o);

  const serverName = o.serverName ?? vet.mcpInstall.serverName;
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(serverName)) throw new Error(`Invalid server name: ${serverName}`);
  const key = `mcp:${serverName}`;
  const lock = await readLock(o.scope, o.projectDir);

  if ((await hasMcpServer(o.scope, o.projectDir, serverName)) && !lock.entries[key]) {
    throw new Error(`A server named "${serverName}" already exists in ${o.scope} scope and is not managed by skillscout. Pass a different server_name.`);
  }
  const location = await setMcpServer(o.scope, o.projectDir, serverName, vet.mcpInstall.config);

  lock.entries[key] = {
    kind: "mcp",
    source: vet.id,
    path: vet.source,
    sha: vet.sha,
    contentHash: vet.contentHash,
    verdict: vet.verdict,
    risk: vet.risk,
    installedAt: new Date().toISOString(),
    registryVersion: vet.registryVersion,
    ...(vet.verdict !== "allow" ? { acknowledgedRisk: true } : {}),
  };
  await writeLock(o.scope, o.projectDir, lock);
  return {
    installed: location,
    serverName,
    version: vet.sha,
    verdict: vet.verdict,
    requiredEnv: vet.mcpInstall.requiredEnv,
    note: vet.mcpInstall.requiredEnv.length
      ? "Set the listed environment variables before starting Claude Code; values are referenced as ${VAR}, never stored."
      : undefined,
    lockfile: lockfilePath(o.scope, o.projectDir),
  };
}

/** Hash the files of an installed skill directory the same way fetchSkill does. */
export async function hashInstalledDir(dir: string): Promise<string> {
  const files: { path: string; content: Buffer }[] = [];
  async function walk(d: string, prefix: string) {
    for (const e of await readdir(d, { withFileTypes: true })) {
      const rel = prefix ? `${prefix}/${e.name}` : e.name;
      if (e.isDirectory()) await walk(join(d, e.name), rel);
      else if (e.isFile()) files.push({ path: rel, content: await readFile(join(d, e.name)) });
    }
  }
  await walk(dir, "");
  return hashFiles(files);
}

/**
 * Remove something skillscout installed. Refuses items it does not manage, and
 * (unless force) skills whose files were changed after install, so local edits
 * are not silently thrown away.
 */
export async function uninstall(kind: "skill" | "mcp" | "plugin", name: string, o: { scope: Scope; projectDir: string; force?: boolean }) {
  const key = `${kind}:${name}`;
  const lock = await readLock(o.scope, o.projectDir);
  const entry = lock.entries[key];
  if (!entry) throw new Error(`${key} is not managed by skillscout in ${o.scope} scope; not removing it.`);

  let removed: string;
  if (kind === "skill") {
    if (!SKILL_DIR_NAME.test(name)) throw new Error(`Unsafe skill name: ${name}`);
    const dir = join(skillsDir(o.scope, o.projectDir), name);
    const local = await hashInstalledDir(dir).catch(() => undefined);
    if (local && local !== entry.contentHash && !o.force) {
      throw new Error(`${dir} was modified after install. Retry with force=true only if the user wants those edits deleted.`);
    }
    await rm(dir, { recursive: true, force: true });
    removed = dir;
  } else if (kind === "plugin") {
    if (!PLUGIN_NAME.test(name)) throw new Error(`Unsafe plugin name: ${name}`);
    await claude(["plugin", "uninstall", `${name}@${MARKETPLACE}`, "--scope", o.scope]);
    await rm(join(marketplaceDir(), "plugins", name), { recursive: true, force: true });
    await writeMarketplace();
    removed = `${name}@${MARKETPLACE}`;
  } else {
    removed = await setMcpServer(o.scope, o.projectDir, name, undefined);
  }
  delete lock.entries[key];
  await writeLock(o.scope, o.projectDir, lock);
  return { removed, key };
}

// ---- plugins --------------------------------------------------------------

const PLUGIN_NAME = /^[a-z0-9][a-z0-9-]{0,63}$/;

/** A local marketplace holding exact copies of vetted plugins, so installs are pinned. */
export function marketplaceDir(): string {
  return join(userClaudeDir(), "skillscout-marketplace");
}

async function writeMarketplace(): Promise<void> {
  const dir = marketplaceDir();
  const names = (await readdir(join(dir, "plugins"), { withFileTypes: true }).catch(() => [])).filter((e) => e.isDirectory()).map((e) => e.name);
  const plugins = [];
  for (const n of names.sort()) {
    let description = "";
    try {
      description = String((JSON.parse(await readFile(join(dir, "plugins", n, ".claude-plugin", "plugin.json"), "utf8")) as { description?: string }).description ?? "");
    } catch {
      /* optional */
    }
    plugins.push({ name: n, source: `./plugins/${n}`, description: description.slice(0, 300) });
  }
  await mkdir(join(dir, ".claude-plugin"), { recursive: true });
  await writeFile(
    join(dir, ".claude-plugin", "marketplace.json"),
    JSON.stringify({ name: MARKETPLACE, owner: { name: "skillscout (vetted local copies)" }, plugins }, null, 2) + "\n",
  );
}

async function claude(args: string[]): Promise<string> {
  try {
    const { stdout } = await exec("claude", args, { timeout: 120000 });
    return stdout;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") throw new Error(`The claude CLI is required for plugins. Run manually: claude ${args.join(" ")}`);
    const err = e as { stderr?: string; message: string };
    throw new Error(`claude ${args.slice(0, 3).join(" ")} failed: ${(err.stderr || err.message).slice(0, 400)}`);
  }
}

export async function installPlugin(refStr: string, sha: string, o: InstallOptions) {
  const ref = parsePluginRef(refStr);
  const id = `${ref.owner}/${ref.repo}:${ref.path ?? ""}`;
  const vet = await loadVet("plugin", id, sha);
  if (!vet) throw new Error(`No vet result for ${id}@${sha}. Run vet_plugin first and pass the sha it returns.`);
  gate(vet, o);
  const fetched = await fetchPlugin({ ...ref, ref: sha, path: vet.path });
  if (fetched.contentHash !== vet.contentHash) throw new Error("Content no longer matches the vetted hash. Re-run vet_plugin.");
  if (!fetched.files.some((f) => f.path === ".claude-plugin/plugin.json")) {
    throw new Error("This plugin has no .claude-plugin/plugin.json, so it cannot be installed from a pinned local copy.");
  }
  const name = vet.name.toLowerCase();
  if (!PLUGIN_NAME.test(name)) throw new Error(`Unsupported plugin name: ${vet.name}`);

  const key = `plugin:${name}`;
  const lock = await readLock(o.scope, o.projectDir);
  const dest = join(marketplaceDir(), "plugins", name);
  const existing = await stat(dest).then(() => true, () => false);
  if (existing && !lock.entries[key] && !(await readLock(o.scope === "user" ? "project" : "user", o.projectDir)).entries[key]) {
    throw new Error(`${dest} exists but is not recorded in a skillscout lockfile; not overwriting it.`);
  }
  await writePluginFiles(fetched.files, dest);
  await writeMarketplace();

  await claude(["plugin", "marketplace", "update", MARKETPLACE]).catch(() => undefined); // first install adds it below
  await claude(["plugin", "install", name, "--marketplace", marketplaceDir(), "--scope", o.scope]);

  lock.entries[key] = {
    kind: "plugin",
    source: vet.source,
    path: vet.path,
    sha: vet.sha,
    contentHash: vet.contentHash,
    verdict: vet.verdict,
    risk: vet.risk,
    installedAt: new Date().toISOString(),
    ...(vet.verdict !== "allow" ? { acknowledgedRisk: true } : {}),
  };
  await writeLock(o.scope, o.projectDir, lock);
  return {
    installed: `${name}@${MARKETPLACE}`,
    copy: dest,
    sha: vet.sha,
    verdict: vet.verdict,
    note:
      o.scope === "project"
        ? "Project scope records the plugin in .claude/settings.json, but the pinned copy lives in your home directory, so teammates need to install it themselves."
        : "Restart Claude Code (or run /plugin) to load it.",
    lockfile: lockfilePath(o.scope, o.projectDir),
  };
}
