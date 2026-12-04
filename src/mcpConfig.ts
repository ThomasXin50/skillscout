import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { copyFile, mkdir, readFile, readlink, realpath, rename, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { isDeepStrictEqual, promisify } from "node:util";
import { parse as parseToml, stringify as stringifyToml } from "smol-toml";
import { codexHome, cursorHome, type Client, type Scope } from "./paths.js";

const exec = promisify(execFile);

type McpDoc = { mcpServers?: Record<string, unknown> };
type McpConfig = Record<string, unknown>;

/** ~/.claude.json, or $CLAUDE_CONFIG_DIR/.claude.json, where Claude Code keeps user-scope MCP servers. */
export function userClaudeJson(): string {
  return process.env.CLAUDE_CONFIG_DIR ? join(resolve(process.env.CLAUDE_CONFIG_DIR), ".claude.json") : join(homedir(), ".claude.json");
}

/** The file holding a client's MCP servers in a scope. */
export function mcpConfigFile(scope: Scope, projectDir: string, client: Client = "claude"): string {
  const root = resolve(projectDir);
  if (client === "codex") return scope === "user" ? join(codexHome(), "config.toml") : join(root, ".codex", "config.toml");
  if (client === "cursor") return scope === "user" ? join(cursorHome(), "mcp.json") : join(root, ".cursor", "mcp.json");
  return scope === "user" ? userClaudeJson() : join(root, ".mcp.json");
}

async function readText(file: string): Promise<string | undefined> {
  try {
    return await readFile(file, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw e;
  }
}

async function readDoc(file: string): Promise<McpDoc> {
  const text = await readText(file);
  if (text === undefined) return {};
  try {
    return JSON.parse(text) as McpDoc;
  } catch {
    throw new Error(`Could not read ${file} as JSON; not modifying it.`);
  }
}

/**
 * Write atomically (temp file + rename), optionally keeping a backup of the previous version.
 * A symlinked file (dotfiles repo) stays a symlink: the file it points to is the one replaced.
 * The backup goes next to the path that was asked for, not into the link's target folder.
 */
export async function writeAtomic(file: string, text: string, backup = false, mode = 0o600): Promise<void> {
  const target = await realpath(file).catch(async () => {
    const link = await readlink(file).catch(() => undefined); // a link whose target does not exist yet
    return link === undefined ? file : resolve(dirname(file), link);
  });
  await mkdir(dirname(target), { recursive: true });
  if (backup) await copyFile(target, `${file}.skillscout.bak`).catch(() => {});
  const tmp = `${target}.skillscout-tmp-${randomBytes(6).toString("hex")}`;
  await writeFile(tmp, text, { mode });
  await rename(tmp, target);
}

/** Whether the client's config has a server of that name. A missing file has none; one that cannot be read or parsed is an error. */
export async function hasMcpServer(scope: Scope, projectDir: string, name: string, client: Client = "claude"): Promise<boolean> {
  const file = mcpConfigFile(scope, projectDir, client);
  if (client === "codex") return Boolean(codexServers(parseCodex((await readText(file)) ?? "", file))[name]);
  return Boolean((await readDoc(file)).mcpServers?.[name]);
}

/**
 * Add (config) or remove (undefined) an MCP server. `config` is the Claude Code
 * shaped entry from the vet result (secrets as ${VAR} placeholders); it is
 * translated for Codex and Cursor.
 * Claude Code user scope prefers the `claude mcp` CLI; if it is not installed,
 * it edits ~/.claude.json atomically with a backup, touching only mcpServers.
 */
export async function setMcpServer(scope: Scope, projectDir: string, name: string, config: McpConfig | undefined, client: Client = "claude"): Promise<string> {
  // Backups are for user-scope files only: project files are in git.
  if (client === "codex") return setCodexServer(mcpConfigFile(scope, projectDir, "codex"), name, config, scope === "user");
  if (client === "cursor") {
    const file = mcpConfigFile(scope, projectDir, "cursor");
    await editJson(file, name, config ? toCursorConfig(config) : undefined, scope === "user");
    return file;
  }
  if (scope === "project") {
    const file = mcpConfigFile("project", projectDir);
    await editJson(file, name, config, false);
    return file;
  }

  try {
    if (config) {
      await exec("claude", ["mcp", "remove", "--scope", "user", name], { timeout: 20000 }).catch((e) => {
        if ((e as NodeJS.ErrnoException).code === "ENOENT") throw e; // CLI missing: use the fallback below
      });
      await exec("claude", ["mcp", "add-json", "--scope", "user", name, JSON.stringify(config)], { timeout: 20000 });
    } else {
      await exec("claude", ["mcp", "remove", "--scope", "user", name], { timeout: 20000 });
    }
    return "user scope (via `claude mcp`)";
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw new Error(`\`claude mcp\` failed: ${(e as Error).message}`);
  }

  const file = userClaudeJson();
  await editJson(file, name, config, true);
  return `${file} (edited directly because the claude CLI was not found; restart Claude Code to pick it up; backup at ${file}.skillscout.bak)`;
}

async function editJson(file: string, name: string, config: McpConfig | undefined, backup: boolean): Promise<void> {
  const doc = await readDoc(file);
  doc.mcpServers ??= {};
  if (config) doc.mcpServers[name] = config;
  else delete doc.mcpServers[name];
  await writeAtomic(file, JSON.stringify(doc, null, 2) + "\n", backup);
}

// ---- Cursor -----------------------------------------------------------------

/** Cursor interpolates ${env:VAR}, not ${VAR}, and infers the transport from command/url. */
export function toCursorConfig(config: McpConfig): McpConfig {
  const conv = (v: unknown): unknown =>
    typeof v === "string"
      ? v.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, "${env:$1}")
      : Array.isArray(v)
        ? v.map(conv)
        : v && typeof v === "object"
          ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, conv(x)]))
          : v;
  const { type: _type, ...rest } = config;
  return conv(rest) as McpConfig;
}

// ---- Codex ------------------------------------------------------------------

const PLACEHOLDER = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$/;

/**
 * Codex's [mcp_servers.<name>] table. Secrets are never stored: stdio servers
 * get `env_vars` (names forwarded from the environment Codex runs in) and HTTP
 * headers get `env_http_headers` (header -> variable name).
 */
export function toCodexConfig(config: McpConfig): McpConfig {
  if (typeof config.url === "string") {
    if (config.type === "sse") throw new Error("Codex supports streamable HTTP remote servers only; this server uses SSE.");
    const out: McpConfig = { url: config.url };
    const headers = Object.entries((config.headers ?? {}) as Record<string, string>);
    if (headers.length) {
      out.env_http_headers = Object.fromEntries(
        headers.map(([h, v]) => {
          const m = PLACEHOLDER.exec(v);
          if (!m) throw new Error(`Header ${h} is not an environment placeholder; refusing to write a literal value.`);
          return [h, m[1]!];
        }),
      );
    }
    return out;
  }
  const out: McpConfig = { command: config.command, args: config.args ?? [] };
  const env = Object.entries((config.env ?? {}) as Record<string, string>);
  if (env.length) {
    for (const [k, v] of env) if (v !== `\${${k}}`) throw new Error(`Env ${k} is not a same-name placeholder; refusing to write a literal value.`);
    out.env_vars = env.map(([k]) => k);
  }
  return out;
}

/** Parse TOML into plain objects (smol-toml returns null-prototype objects, which deep-equal checks treat as different). */
function plainToml(text: string): Record<string, unknown> {
  return JSON.parse(JSON.stringify(parseToml(text))) as Record<string, unknown>;
}

function parseCodex(text: string, file: string): Record<string, unknown> {
  try {
    return plainToml(text);
  } catch {
    throw new Error(`Could not parse ${file} as TOML; not modifying it.`);
  }
}

function codexServers(doc: Record<string, unknown>): Record<string, unknown> {
  const s = doc.mcp_servers;
  return s && typeof s === "object" ? (s as Record<string, unknown>) : {};
}

/** Remove the [mcp_servers.<name>] table and its sub-tables, leaving every other line (and comment) as it was. */
export function removeCodexTable(text: string, name: string): string {
  const header = /^\s*\[\s*mcp_servers\s*\.\s*(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_-]+))\s*(\.[^\]]*)?\]\s*(#.*)?$/;
  const out: string[] = [];
  let skipping = false;
  for (const line of text.split("\n")) {
    if (/^\s*\[/.test(line)) {
      const m = header.exec(line);
      skipping = Boolean(m && (m[1] ?? m[2] ?? m[3]) === name);
    }
    if (!skipping) out.push(line);
  }
  return out.join("\n").replace(/\n{3,}/g, "\n\n");
}

async function setCodexServer(file: string, name: string, config: McpConfig | undefined, backup: boolean): Promise<string> {
  const before = (await readText(file)) ?? "";
  const doc = parseCodex(before, file);

  let text = removeCodexTable(before, name);
  if (config) {
    const block = stringifyToml({ mcp_servers: { [name]: toCodexConfig(config) } }).trim();
    text = (text.trimEnd() ? text.trimEnd() + "\n\n" : "") + block + "\n";
  }

  // Check the edit did exactly what was meant: our entry set (or gone), everything else unchanged.
  const unsafe = new Error(`Could not edit ${file} safely (the [mcp_servers.${name}] entry is defined in a form skillscout does not rewrite). Edit it by hand.`);
  let after: Record<string, unknown>;
  try {
    after = plainToml(text);
  } catch {
    throw unsafe;
  }
  const strip = (d: Record<string, unknown>) => {
    const { mcp_servers: _s, ...rest } = d;
    const servers = { ...codexServers(d) };
    delete servers[name];
    return { rest, servers };
  };
  const ok =
    isDeepStrictEqual(strip(doc), strip(after)) &&
    (config ? isDeepStrictEqual(codexServers(after)[name], toCodexConfig(config)) : !(name in codexServers(after)));
  if (!ok) throw unsafe;

  await writeAtomic(file, text, backup);
  return file;
}
