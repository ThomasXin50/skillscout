import { homedir } from "node:os";
import path, { join, resolve } from "node:path";

export function cacheDir(): string {
  return process.env.SKILLSCOUT_CACHE_DIR
    ? resolve(process.env.SKILLSCOUT_CACHE_DIR)
    : join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "skillscout");
}

export function userClaudeDir(): string {
  return process.env.CLAUDE_CONFIG_DIR ? resolve(process.env.CLAUDE_CONFIG_DIR) : join(homedir(), ".claude");
}

/** ~/.codex, or $CODEX_HOME. */
export function codexHome(): string {
  return process.env.CODEX_HOME ? resolve(process.env.CODEX_HOME) : join(homedir(), ".codex");
}

export function cursorHome(): string {
  return join(homedir(), ".cursor");
}

export type Scope = "project" | "user";

/** Make a project_dir absolute. A leading ~ is expanded here: no shell does it for a tool argument. */
export function expandHome(dir: string, p: typeof path.posix = path, home = homedir()): string {
  return p.resolve(/^~(?=$|[\\/])/.test(dir) ? p.join(home, dir.slice(1)) : dir);
}

/** Whether `dir` is the home directory or a filesystem root (/, C:\, \\server\share\): never a project. */
export function isHomeOrRoot(dir: string, p: typeof path.posix = path, home = homedir()): boolean {
  const norm = (d: string) => (p.sep === "\\" ? p.resolve(d).toLowerCase() : p.resolve(d));
  const d = norm(dir);
  return d === norm(home) || d === norm(p.parse(d).root);
}

/** The coding agent an install is for. Plugins exist only for Claude Code. */
export type Client = "claude" | "codex" | "cursor";
export const CLIENTS = ["claude", "codex", "cursor"] as const;

/** Map an MCP clientInfo.name (e.g. "claude-code", "codex-mcp-client", "cursor-vscode") to a client. */
export function clientFromName(name: string | undefined): Client | undefined {
  if (!name) return undefined;
  if (/codex/i.test(name)) return "codex";
  if (/cursor/i.test(name)) return "cursor";
  if (/claude/i.test(name)) return "claude";
  return undefined;
}

/** Where skillscout installs skills for a client. */
export function skillsDir(scope: Scope, projectDir: string, client: Client = "claude"): string {
  const root = resolve(projectDir);
  switch (client) {
    case "codex": // Codex reads .agents/skills (repo) and ~/.agents/skills (user).
      return scope === "user" ? join(homedir(), ".agents", "skills") : join(root, ".agents", "skills");
    case "cursor":
      return scope === "user" ? join(cursorHome(), "skills") : join(root, ".cursor", "skills");
    default:
      return scope === "user" ? join(userClaudeDir(), "skills") : join(root, ".claude", "skills");
  }
}

/** Every directory a client loads skills from in a scope (for the context-cost estimate). */
export function skillReadDirs(scope: Scope, projectDir: string, client: Client = "claude"): string[] {
  if (client !== "cursor") return [skillsDir(scope, projectDir, client)];
  // Cursor also reads Claude Code's and Codex's skill folders.
  const base = scope === "user" ? homedir() : resolve(projectDir);
  return [skillsDir(scope, projectDir, "cursor"), skillsDir(scope, projectDir, "claude"), join(base, ".codex", "skills")];
}

export function lockfilePath(scope: Scope, projectDir: string, client: Client = "claude"): string {
  const root = resolve(projectDir);
  switch (client) {
    case "codex":
      return scope === "user" ? join(codexHome(), "skillscout.lock.json") : join(root, ".codex", "skillscout.lock.json");
    case "cursor":
      return scope === "user" ? join(cursorHome(), "skillscout.lock.json") : join(root, ".cursor", "skillscout.lock.json");
    default:
      return scope === "user" ? join(userClaudeDir(), "skillscout.lock.json") : join(root, ".claude", "skillscout.lock.json");
  }
}
