import { execFile } from "node:child_process";
import { copyFile, readFile, rename, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import type { Scope } from "./paths.js";

const exec = promisify(execFile);

type McpDoc = { mcpServers?: Record<string, unknown> };

/** ~/.claude.json, or $CLAUDE_CONFIG_DIR/.claude.json, where Claude Code keeps user-scope MCP servers. */
export function userClaudeJson(): string {
  return process.env.CLAUDE_CONFIG_DIR ? join(resolve(process.env.CLAUDE_CONFIG_DIR), ".claude.json") : join(homedir(), ".claude.json");
}

async function readDoc(file: string): Promise<McpDoc> {
  try {
    return JSON.parse(await readFile(file, "utf8")) as McpDoc;
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return {};
    throw new Error(`Could not read ${file} as JSON; not modifying it.`);
  }
}

/** Write atomically (temp file + rename), optionally keeping a backup of the previous version. */
async function writeDoc(file: string, doc: McpDoc, backup: boolean): Promise<void> {
  if (backup) await copyFile(file, `${file}.skillscout.bak`).catch(() => {});
  const tmp = `${file}.skillscout-tmp-${process.pid}`;
  await writeFile(tmp, JSON.stringify(doc, null, 2) + "\n", { mode: 0o600 });
  await rename(tmp, file);
}

export async function hasMcpServer(scope: Scope, projectDir: string, name: string): Promise<boolean> {
  const file = scope === "project" ? join(resolve(projectDir), ".mcp.json") : userClaudeJson();
  const doc = await readDoc(file).catch(() => ({}) as McpDoc);
  return Boolean(doc.mcpServers?.[name]);
}

/**
 * Add (config) or remove (undefined) an MCP server.
 * Project scope edits <project>/.mcp.json directly (that file is meant to be edited).
 * User scope prefers the `claude mcp` CLI; if it is not installed, it edits
 * ~/.claude.json atomically with a backup, touching only the mcpServers key.
 */
export async function setMcpServer(scope: Scope, projectDir: string, name: string, config: Record<string, unknown> | undefined): Promise<string> {
  if (scope === "project") {
    const file = join(resolve(projectDir), ".mcp.json");
    const doc = await readDoc(file);
    doc.mcpServers ??= {};
    if (config) doc.mcpServers[name] = config;
    else delete doc.mcpServers[name];
    await writeDoc(file, doc, false);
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
  const doc = await readDoc(file);
  doc.mcpServers ??= {};
  if (config) doc.mcpServers[name] = config;
  else delete doc.mcpServers[name];
  await writeDoc(file, doc, true);
  return `${file} (edited directly because the claude CLI was not found; restart Claude Code to pick it up; backup at ${file}.skillscout.bak)`;
}
