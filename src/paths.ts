import { homedir } from "node:os";
import { join, resolve } from "node:path";

export function cacheDir(): string {
  return process.env.SKILLSCOUT_CACHE_DIR
    ? resolve(process.env.SKILLSCOUT_CACHE_DIR)
    : join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "skillscout");
}

export function userClaudeDir(): string {
  return process.env.CLAUDE_CONFIG_DIR ? resolve(process.env.CLAUDE_CONFIG_DIR) : join(homedir(), ".claude");
}

export type Scope = "project" | "user";

export function skillsDir(scope: Scope, projectDir: string): string {
  return scope === "user" ? join(userClaudeDir(), "skills") : join(resolve(projectDir), ".claude", "skills");
}

export function lockfilePath(scope: Scope, projectDir: string): string {
  return scope === "user"
    ? join(userClaudeDir(), "skillscout.lock.json")
    : join(resolve(projectDir), ".claude", "skillscout.lock.json");
}
