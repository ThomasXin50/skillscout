import { chmod, mkdir, readdir, readFile, realpath, rename, rm, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import path, { dirname, join, resolve, sep } from "node:path";
import type { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { fetchSkill, hashFiles } from "./fetchSkill.js";
import { expandHome, isHomeOrRoot, lockfilePath, skillsDir, type Client, type Scope } from "./paths.js";
import { parseSkillRef, refId } from "./ref.js";
import { loadVet } from "./vetCache.js";
import { hasMcpServer, mcpConfigFile, setMcpServer, writeAtomic } from "./mcpConfig.js";
import { fetchPlugin, parsePluginRef, writePluginFiles } from "./vetPlugin.js";
import { userClaudeDir } from "./paths.js";
import { claudeCliHint, execClaude } from "./claudeCli.js";
import { walkFiles } from "./walk.js";

const MARKETPLACE = "skillscout";
import type { LockEntry, Lockfile, VetResult } from "./types.js";

export interface InstallOptions {
  scope: Scope;
  projectDir: string;
  /** Which coding agent to install for. Default: claude. */
  client?: Client;
  /** Required when the verdict is "review": the user has seen the findings and agreed. */
  acknowledgeRisk?: boolean;
  /** Required when the verdict is "block". Only when the user explicitly insists after reading the files. Waives nothing else. */
  force?: boolean;
  /** Replace what is already on disk: a skill edited locally or from a different source, or a plugin copy no lockfile records. */
  overwrite?: boolean;
  /** Set when the client can ask the user directly (see userConfirm). The user's answer then decides, whatever flags the agent passed. */
  confirm?: Confirm;
  /**
   * The user has allowed the agent to approve review verdicts itself (a setting, or the box in the form):
   * acknowledgeRisk then counts without a form. Blocks and overwrites still go to the user.
   */
  agentMayApprove?: boolean;
}

/** What the user is asked to confirm: `action` completes "Do you want to ...". */
export interface Ask {
  item: string;
  verdict: string;
  reasons: string[];
  action: string;
  /** Offer the user a box that lets the agent approve this kind of step itself for the rest of the session. */
  delegable?: boolean;
}
export type Confirm = (ask: Ask) => Promise<boolean>;

/**
 * A Confirm that asks the user through an MCP elicitation form, or undefined when the
 * client cannot show one. Only an accepted form with the box ticked is a yes. A dismissed form
 * ("cancel", also what a client answers when nobody is there to see it) is no answer at all: it
 * throws, so nothing is installed, but it is not reported as the user's no.
 * `onDelegate` runs when the user says yes and also ticks the box letting the agent approve review items.
 */
export function userConfirm(srv: Pick<Server, "getClientCapabilities" | "elicitInput">, onDelegate?: () => void): Confirm | undefined {
  if (!srv.getClientCapabilities()?.elicitation?.form) return undefined;
  return async (ask) => {
    const offer = ask.delegable && onDelegate;
    const reasons = ask.reasons.slice(0, 3).map((r) => `\n- ${r.slice(0, 300)}`).join("");
    const r = await srv
      .elicitInput(
        {
          mode: "form",
          message: `skillscout: ${ask.action}?\nItem: ${ask.item}\nVerdict: ${ask.verdict}${reasons}`,
          requestedSchema: {
            type: "object",
            properties: {
              confirm: { type: "boolean", title: "Yes, go ahead", default: false },
              ...(offer ? { delegate: { type: "boolean" as const, title: "Stop asking for review items this session", default: false } } : {}),
            },
            required: ["confirm"],
          },
        },
        { timeout: 5 * 60_000 },
      )
      .catch((e) => {
        throw noAnswer((e as Error).message);
      });
    if (r.action === "cancel") throw noAnswer("the form was dismissed, or could not be shown");
    const yes = r.action === "accept" && r.content?.confirm === true;
    if (yes && offer && r.content?.delegate === true) offer();
    return yes;
  };
}

function noAnswer(why: string): Error {
  return new Error(
    `Could not ask the user to confirm (${why}). Nothing was changed. This is not a no: do not say the user declined. ` +
      "Tell them it is waiting for their answer in skillscout's form, and try again once they are there and want it.",
  );
}

/**
 * A step that needs the user's say-so. With `confirm` the user is asked directly and a no stops it,
 * even if the agent passed the flag. Without it the agent must have passed the flag.
 */
async function approve(o: InstallOptions, flag: boolean | undefined, ask: Ask, refusal: string): Promise<void> {
  if (!o.confirm) {
    if (!flag) throw new Error(refusal);
  } else if (!(await o.confirm(ask))) {
    throw new Error(`The user declined to ${ask.action} (${ask.item}). Nothing was changed; do not retry unless they ask.`);
  }
}

/**
 * The project directory, absolute. Project-scope installs refuse the home directory and filesystem
 * roots: project_dir defaults to the server's working directory, which is one of those when the
 * server is started from a user-level config, and "project" files there would be ~/.claude or /.claude.
 */
async function projectDirOf(o: { scope: Scope; projectDir: string }): Promise<string> {
  const dir = expandHome(o.projectDir);
  const real = (d: string) => realpath(d).catch(() => d);
  if (o.scope === "project" && (isHomeOrRoot(dir) || isHomeOrRoot(await real(dir), path, await real(homedir())))) {
    throw new Error(`Refusing a project-scope install into ${dir}: that is the home directory or a filesystem root, not a project. Pass project_dir (the project's absolute path), or use scope "user".`);
  }
  return dir;
}

/**
 * Runs the mutating entry points one at a time. Each one reads the lockfile, awaits
 * the network or a CLI, then writes it back; in parallel the last writer would drop the others' entries.
 */
let queue: Promise<unknown> = Promise.resolve();
function serial<A extends unknown[], R>(fn: (...a: A) => Promise<R>): (...a: A) => Promise<R> {
  return (...a) => {
    const run = queue.then(() => fn(...a));
    queue = run.catch(() => undefined);
    return run;
  };
}

const writeJson = (file: string, data: unknown) => writeAtomic(file, JSON.stringify(data, null, 2) + "\n", false, 0o644);
const forced = (v: VetResult) => (v.verdict === "block" ? { forced: true as const } : {});
const commitHint = (o: InstallOptions, lockfile: string, what: string, why = "get the same pinned content") =>
  o.scope === "project" ? { next: `Commit ${lockfile} and ${what} so teammates ${why}.` } : {};

async function gate(v: VetResult, o: InstallOptions): Promise<void> {
  if (v.verdict === "block") {
    // A block takes both: the agent's force (the user insisted after seeing the findings) and,
    // where the client can ask, the user's own yes. One click on a form is not enough for a block.
    if (!o.force) {
      throw new Error(
        `Refusing to install ${v.id}: verdict is BLOCK (${v.reasons.join(" ")}). ` +
          "Show the findings to the user. Only retry with force=true if the user explicitly insists after reviewing them.",
      );
    }
    await approve(
      o,
      o.force,
      { item: v.id, verdict: v.verdict, reasons: v.reasons, action: "install an item skillscout BLOCKED" },
      `Refusing to install ${v.id}: verdict is BLOCK (${v.reasons.join(" ")}). ` +
        "Show the findings to the user. Only retry with force=true if the user explicitly insists after reviewing them.",
    );
  } else if (v.verdict === "review") {
    if (o.agentMayApprove && o.acknowledgeRisk) return;
    await approve(
      o,
      o.acknowledgeRisk,
      { item: v.id, verdict: v.verdict, reasons: v.reasons, action: "install an item that needs review", delegable: true },
      `${v.id} needs review (${v.reasons.join(" ")}). Show the findings to the user and retry with acknowledge_risk=true only after they approve.`,
    );
  }
}

export async function readLock(scope: Scope, projectDir: string, client: Client = "claude"): Promise<Lockfile> {
  const p = lockfilePath(scope, projectDir, client);
  let text: string;
  try {
    text = await readFile(p, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return { version: 1, entries: {} };
    throw new Error(`Cannot read ${p}: ${(e as Error).message}`);
  }
  // A damaged lockfile is never treated as empty: the next write would drop every pin.
  let l: Lockfile;
  try {
    l = JSON.parse(text) as Lockfile;
  } catch (e) {
    throw new Error(`${p} is not valid JSON (${(e as Error).message}). Fix or remove it; skillscout will not overwrite it.`);
  }
  if (l?.version !== 1 || !l.entries || typeof l.entries !== "object") {
    throw new Error(`${p} is not a version 1 skillscout lockfile. Fix or remove it; skillscout will not overwrite it.`);
  }
  return l;
}

async function writeLock(scope: Scope, projectDir: string, lock: Lockfile, client: Client = "claude"): Promise<void> {
  const sorted: Lockfile = { version: 1, entries: Object.fromEntries(Object.entries(lock.entries).sort(([a], [b]) => a.localeCompare(b))) };
  await writeJson(lockfilePath(scope, projectDir, client), sorted);
}

// No trailing dot and no Windows device name (con, nul, com1...): those cannot be directories there.
const SKILL_DIR_NAME = /^(?!(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$))[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9_-])?$/i;

export const installSkill = serial(async (refStr: string, sha: string, o: InstallOptions) => {
  o = { ...o, projectDir: await projectDirOf(o) };
  const ref = parseSkillRef(refStr);
  const id = refId(ref);
  const vet = await loadVet("skill", id, sha);
  if (!vet) throw new Error(`No vet result for ${id}@${sha}. Run vet_skill first and pass the sha it returns.`);
  refuseIncomplete(vet.skipped ?? [], `${vet.source}:${vet.path}`);
  await gate(vet, o);

  // Re-fetch at the pinned commit and confirm we install exactly what was vetted.
  const fetched = await fetchSkill({ ...ref, ref: sha, path: vet.path });
  refuseIncomplete(fetched.skipped, `${vet.source}:${vet.path}`);
  if (!fetched.files.some((f) => f.path === "SKILL.md")) throw new Error(`Refusing to install ${vet.source}:${vet.path}: the fetched files have no SKILL.md.`);
  if (fetched.contentHash !== vet.contentHash) {
    throw new Error(`Content at ${sha} no longer matches the vetted content hash. Re-run vet_skill.`);
  }

  const dirName = SKILL_DIR_NAME.test(vet.name) ? vet.name : ref.skill;
  if (!SKILL_DIR_NAME.test(dirName)) throw new Error(`Unsafe skill directory name: ${dirName}`);
  const client = o.client ?? "claude";
  const base = skillsDir(o.scope, o.projectDir, client);
  const dest = join(base, dirName);
  const key = `skill:${dirName}`;
  const lock = await readLock(o.scope, o.projectDir, client);

  const exists = await stat(dest).then(() => true, () => false);
  const prev = lock.entries[key];
  // Same bytes with no lock entry is an install that stopped before the lockfile was written: adopt it.
  if (exists && !prev && (await hashInstalledDir(dest).catch(() => undefined)) !== vet.contentHash) {
    throw new Error(`${dest} already exists and is not managed by skillscout. Not overwriting it.`);
  }
  if (exists && prev) {
    const item = { item: id, verdict: vet.verdict, reasons: vet.reasons };
    if (prev.source !== vet.source || prev.path !== vet.path) {
      await approve(
        o,
        o.overwrite,
        { ...item, action: `replace the installed skill ${dirName} (from ${prev.source}:${prev.path})` },
        `${dest} holds a different skill (${prev.source}:${prev.path}). Ask the user; retry with overwrite=true only if they want it replaced by ${vet.source}:${vet.path}.`,
      );
    } else if ((await hashInstalledDir(dest).catch(() => undefined)) !== prev.contentHash) {
      await approve(
        o,
        o.overwrite,
        { ...item, action: `overwrite the local edits in ${dest}` },
        `${dest} was modified after install. Ask the user; retry with overwrite=true only if they want those edits overwritten.`,
      );
    }
  }

  await mkdir(base, { recursive: true });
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
    ...forced(vet),
  };
  lock.entries[key] = entry;
  await writeLock(o.scope, o.projectDir, lock, client);
  const lockfile = lockfilePath(o.scope, o.projectDir, client);
  return { client, installed: dest, name: dirName, sha: vet.sha, verdict: vet.verdict, lockfile, ...commitHint(o, lockfile, dest) };
});

export const installMcp = serial(async (name: string, version: string, o: InstallOptions & { serverName?: string }) => {
  o = { ...o, projectDir: await projectDirOf(o) };
  const vet = await loadVet("mcp", name, version);
  if (vet && !vet.mcpInstall) throw new Error(`${name}@${version} has no install plan, so it cannot be installed: ${vet.reasons.join(" ")}`);
  if (!vet?.mcpInstall) throw new Error(`No vet result for ${name}@${version}. Run vet_mcp_server first and pass the version it returns.`);
  await gate(vet, o);

  const serverName = o.serverName ?? vet.mcpInstall.serverName;
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(serverName)) throw new Error(`Invalid server name: ${serverName}`);
  const client = o.client ?? "claude";
  const key = `mcp:${serverName}`;
  const lock = await readLock(o.scope, o.projectDir, client);

  if ((await hasMcpServer(o.scope, o.projectDir, serverName, client)) && !lock.entries[key]) {
    throw new Error(`A server named "${serverName}" already exists in ${client}'s ${o.scope} scope and is not managed by skillscout. Pass a different server_name.`);
  }
  const location = await setMcpServer(o.scope, o.projectDir, serverName, vet.mcpInstall.config, client);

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
    ...forced(vet),
  };
  await writeLock(o.scope, o.projectDir, lock, client);
  const notes = [
    vet.mcpInstall.requiredEnv.length
      ? `Set the listed environment variables before starting ${CLIENT_NAME[client]}; the config only references them by name, never stores values.`
      : "",
    client === "codex" && o.scope === "project" ? "Codex loads .codex/config.toml only for trusted projects." : "",
    client !== "claude" ? `Restart ${CLIENT_NAME[client]} (or reload its MCP servers) to pick it up.` : "",
  ].filter(Boolean);
  const lockfile = lockfilePath(o.scope, o.projectDir, client);
  return {
    client,
    installed: location,
    serverName,
    version: vet.sha,
    verdict: vet.verdict,
    requiredEnv: vet.mcpInstall.requiredEnv,
    note: notes.length ? notes.join(" ") : undefined,
    lockfile,
    ...commitHint(o, lockfile, location),
  };
});

/** Hash the files of an installed skill directory the same way fetchSkill does. */
export async function hashInstalledDir(dir: string): Promise<string> {
  const files: { path: string; content: Buffer }[] = [];
  for await (const f of walkFiles(dir)) files.push({ path: f.rel, content: await readFile(f.path) });
  return hashFiles(files);
}

/**
 * Remove something skillscout installed. Refuses items it does not manage, and
 * (unless force) skills whose files were changed after install, so local edits
 * are not silently thrown away.
 */
export const uninstall = serial(async (kind: "skill" | "mcp" | "plugin", name: string, o: { scope: Scope; projectDir: string; client?: Client; force?: boolean }) => {
  const client = o.client ?? "claude";
  o = { ...o, projectDir: expandHome(o.projectDir) };
  const key = `${kind}:${name}`;
  const lock = await readLock(o.scope, o.projectDir, client);
  const entry = lock.entries[key];
  if (!entry) throw new Error(`${key} is not managed by skillscout in ${client}'s ${o.scope} scope; not removing it.`);

  let removed: string;
  let note: string | undefined;
  if (kind === "skill") {
    if (!SKILL_DIR_NAME.test(name)) throw new Error(`Unsafe skill name: ${name}`);
    const dir = join(skillsDir(o.scope, o.projectDir, client), name);
    const local = await hashInstalledDir(dir).catch(() => undefined);
    if (local && local !== entry.contentHash && !o.force) {
      throw new Error(`${dir} was modified after install. Retry with force=true only if the user wants those edits deleted.`);
    }
    await rm(dir, { recursive: true, force: true });
    removed = dir;
  } else if (kind === "plugin") {
    if (!PLUGIN_NAME.test(name)) throw new Error(`Unsafe plugin name: ${name}`);
    try {
      await claude(["plugin", "uninstall", `${name}@${MARKETPLACE}`, "--scope", o.scope], o.projectDir);
    } catch (e) {
      // Already gone from Claude Code (e.g. the user ran /plugin uninstall): still clear our record.
      if (!o.force && !/not found in installed plugins|is not installed/i.test((e as Error).message)) {
        throw new Error(`${(e as Error).message} If the plugin is already removed from Claude Code, retry with force=true to clear skillscout's record.`);
      }
    }
    const others = await otherPins(name, lockfilePath(o.scope, o.projectDir), o.projectDir);
    if (others.length) {
      note = `Kept the pinned copy in ${marketplaceDir()}: still used by ${others.join(", ")}.`;
    } else {
      await rm(join(marketplaceDir(), "plugins", name), { recursive: true, force: true });
      await writeMarketplace();
    }
    removed = `${name}@${MARKETPLACE}`;
  } else if (await hasMcpServer(o.scope, o.projectDir, name, client)) {
    removed = await setMcpServer(o.scope, o.projectDir, name, undefined, client);
  } else {
    // Removed by hand: there is nothing to edit, so only the record goes.
    removed = mcpConfigFile(o.scope, o.projectDir, client);
    note = `"${name}" was already gone from ${removed}; removed skillscout's lockfile entry for it.`;
  }
  delete lock.entries[key];
  await writeLock(o.scope, o.projectDir, lock, client);
  return { client, removed, key, ...(note ? { note } : {}) };
});

// ---- plugins --------------------------------------------------------------

const PLUGIN_NAME = /^[a-z0-9][a-z0-9-]{0,63}$/;
const CLIENT_NAME: Record<Client, string> = { claude: "Claude Code", codex: "Codex", cursor: "Cursor" };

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
  await writeJson(join(dir, ".claude-plugin", "marketplace.json"), { name: MARKETPLACE, owner: { name: "skillscout (vetted local copies)" }, plugins });
}

/** Whether a lockfile pins `key`. One that cannot be read counts as pinning it, so a shared copy is never deleted on a guess. */
async function pins(lockPath: string, key: string): Promise<boolean> {
  try {
    return !!(JSON.parse(await readFile(lockPath, "utf8")) as Lockfile).entries?.[key];
  } catch (e) {
    return (e as NodeJS.ErrnoException).code !== "ENOENT";
  }
}

const refsPath = () => join(marketplaceDir(), "refs.json");

/**
 * Lockfiles other than `own` that pin this plugin. There is one marketplace copy
 * per machine but a lockfile per project and scope, so refs.json lists every
 * lockfile that installed a plugin. This project's two lockfiles are always
 * checked as well, which covers installs made before refs.json existed.
 */
async function otherPins(name: string, own: string, projectDir: string): Promise<string[]> {
  const listed = (await readFile(refsPath(), "utf8").then(JSON.parse).catch(() => ({})))?.[name];
  const candidates = new Set<string>([...(Array.isArray(listed) ? listed : []), lockfilePath("user", projectDir), lockfilePath("project", projectDir)]);
  candidates.delete(own);
  const out: string[] = [];
  for (const p of candidates) if (typeof p === "string" && (await pins(p, `plugin:${name}`))) out.push(p);
  return out;
}

/** `cwd` matters for --scope project: the CLI resolves the project from its working directory. */
async function claude(args: string[], cwd?: string): Promise<string> {
  try {
    const { stdout } = await execClaude(args, { timeout: 120000, ...(cwd ? { cwd } : {}) });
    return stdout;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") throw new Error(`The claude CLI is required for plugins. Run manually: claude ${args.join(" ")}${claudeCliHint()}`);
    const err = e as { stderr?: string; message: string };
    throw new Error(`claude ${args.slice(0, 3).join(" ")} failed: ${(err.stderr || err.message).slice(0, 400)}`);
  }
}

export const installPlugin = serial(async (refStr: string, sha: string, o: InstallOptions) => {
  if ((o.client ?? "claude") !== "claude") throw new Error("Plugins are a Claude Code feature; there is nothing to install them into for Codex or Cursor. Look for the same thing as a skill or MCP server.");
  o = { ...o, projectDir: await projectDirOf(o) };
  const ref = parsePluginRef(refStr);
  const id = `${ref.owner}/${ref.repo}:${ref.path ?? ""}`;
  const vet = await loadVet("plugin", id, sha);
  if (!vet) throw new Error(`No vet result for ${id}@${sha}. Run vet_plugin first and pass the sha it returns.`);
  refuseIncomplete(vet.skipped ?? [], `${vet.source}:${vet.path}`);
  await gate(vet, o);
  const fetched = await fetchPlugin({ ...ref, ref: sha, path: vet.path });
  refuseIncomplete(fetched.skipped, `${vet.source}:${vet.path}`);
  if (fetched.contentHash !== vet.contentHash) throw new Error("Content no longer matches the vetted hash. Re-run vet_plugin.");
  if (!fetched.files.some((f) => f.path === ".claude-plugin/plugin.json")) {
    throw new Error("This plugin has no .claude-plugin/plugin.json, so it cannot be installed from a pinned local copy.");
  }
  const name = vet.name.toLowerCase();
  if (!PLUGIN_NAME.test(name)) throw new Error(`Unsupported plugin name: ${vet.name}`);

  const key = `plugin:${name}`;
  const lock = await readLock(o.scope, o.projectDir);
  const dest = join(marketplaceDir(), "plugins", name);
  const own = lockfilePath(o.scope, o.projectDir);
  const others = await otherPins(name, own, o.projectDir);
  // The copy is shared by every project and scope. Identical bytes can be shared; a different version cannot.
  const copyHash = await hashInstalledDir(dest).catch(() => undefined);
  if (copyHash !== undefined && copyHash !== vet.contentHash) {
    if (others.length) {
      throw new Error(
        `${dest} holds a different version of ${name}, pinned by ${others.join(", ")}. The copy is shared: install that same sha here, or uninstall the plugin there first.`,
      );
    }
    if (!lock.entries[key]) {
      await approve(
        o,
        o.overwrite,
        { item: id, verdict: vet.verdict, reasons: vet.reasons, action: `replace the unrecorded copy of ${name} in ${dest}` },
        `${dest} exists with different content and no lockfile skillscout knows of records it (a failed earlier install, or another project's). Ask the user; retry with overwrite=true only if they want it replaced.`,
      );
    }
  }
  if (copyHash !== vet.contentHash) await writePluginFiles(fetched.files, dest);
  await writeMarketplace();

  await claude(["plugin", "marketplace", "update", MARKETPLACE]).catch(() => undefined); // first install adds it below
  try {
    await claude(["plugin", "install", name, "--marketplace", marketplaceDir(), "--scope", o.scope], o.projectDir);
  } catch (e) {
    // Do not leave a copy no lockfile records: it would block every retry.
    if (copyHash === undefined) {
      await rm(dest, { recursive: true, force: true });
      await writeMarketplace();
    }
    throw e;
  }

  lock.entries[key] = {
    kind: "plugin",
    source: vet.source,
    path: vet.path,
    sha: vet.sha,
    contentHash: vet.contentHash,
    verdict: vet.verdict,
    risk: vet.risk,
    installedAt: new Date().toISOString(),
    ...forced(vet),
  };
  await writeLock(o.scope, o.projectDir, lock);
  const refs = (await readFile(refsPath(), "utf8").then(JSON.parse).catch(() => ({}))) as Record<string, string[]>;
  await writeJson(refsPath(), { ...refs, [name]: [...others, own] });
  return {
    installed: `${name}@${MARKETPLACE}`,
    copy: dest,
    sha: vet.sha,
    verdict: vet.verdict,
    note:
      o.scope === "project"
        ? "Project scope records the plugin in .claude/settings.json, but the pinned copy lives in your home directory, so teammates need to install it themselves."
        : "Restart Claude Code (or run /plugin) to load it.",
    lockfile: own,
    ...commitHint(o, own, join(resolve(o.projectDir), ".claude", "settings.json"), "can install the same pinned sha"),
  };
});

/** Skills and plugins are installed by copying the fetched files, so a partial fetch would install a broken item. No flag overrides this. */
function refuseIncomplete(skipped: { path: string; reason: string }[], what: string): void {
  if (!skipped.length) return;
  throw new Error(
    `Refusing to install ${what}: ${skipped.length} file(s) were not fetched (${[...new Set(skipped.map((s) => s.reason))].join(", ")}), e.g. ${skipped.slice(0, 3).map((s) => s.path).join(", ")}. ` +
      "A partial copy would be broken and partly unvetted. Tell the user it is too large for skillscout to vet; force and overwrite do not change this.",
  );
}
