import { execFile } from "node:child_process";
import { open, readFile, realpath, stat } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

/**
 * How skillscout runs the `claude` CLI.
 *
 * macOS and Linux: `execFile("claude", args)`, the operating system finds it on PATH.
 *
 * Windows: Node cannot run an npm-installed `claude` that way. npm puts a `claude.cmd`
 * batch file on PATH, `execFile` does not look for `.cmd`, and since the fix for
 * CVE-2024-27980 Node refuses to start a batch file unless a command interpreter is
 * asked to run it, which would have cmd.exe re-parse arguments that come from third
 * parties. So this module never runs a batch file and never asks for a command
 * interpreter. It looks on PATH itself and runs one of:
 *   - `claude.exe` (native installer, or a package manager's .exe launcher), directly;
 *   - the program the `claude.cmd` npm launcher wraps: a JS file run with this
 *     process's own Node, or a bundled .exe run directly.
 * If neither can be worked out it fails with code ENOENT without starting anything,
 * which is the "CLI not installed" case both callers already handle.
 */

const exec = promisify(execFile);

export interface ClaudeCliContext {
  platform?: NodeJS.Platform;
  env?: Record<string, string | undefined>;
  /** The Node binary used to run a JS entry point. Default: process.execPath. */
  execPath?: string;
}

export interface ClaudeCli {
  /** bare: by name, found by the OS. exe / node-script: absolute paths found here. unresolved: nothing safe to run. */
  kind: "bare" | "exe" | "node-script" | "unresolved";
  file: string;
  /** Arguments that go before the caller's own (the JS entry point, for node-script). */
  prefixArgs: string[];
  /** The `claude.cmd` this was derived from, when there was one. */
  shim?: string;
  /** Why it is unresolved. */
  reason?: string;
}

export interface ClaudeExecOptions {
  timeout: number;
  cwd?: string;
}

const DEFAULT_PATHEXT = ".COM;.EXE;.BAT;.CMD";
const PACKAGE = ["node_modules", "@anthropic-ai", "claude-code"];
const MAX_SHIM_BYTES = 64 * 1024;
const MAX_PACKAGE_JSON_BYTES = 1024 * 1024;

let cached: ClaudeCli | undefined;
let lastProblem = "";

/**
 * Run `claude` with these arguments. Same result and errors as the promisified
 * `execFile("claude", args, options)` it replaces; on Windows a CLI that cannot be
 * run safely is reported as an error with code ENOENT.
 */
export async function execClaude(args: string[], options: ClaudeExecOptions, ctx?: ClaudeCliContext): Promise<{ stdout: string; stderr: string }> {
  if ((ctx?.platform ?? process.platform) !== "win32") return exec("claude", args, options);

  const cli = ctx ? await resolveClaudeCli(ctx) : (cached ??= await resolveClaudeCli());
  if (cli.kind === "unresolved") {
    if (!ctx) cached = undefined; // look again next time: the CLI may get installed while the server runs
    lastProblem = cli.shim ? (cli.reason ?? "") : "";
    throw Object.assign(new Error(cli.reason ?? "The claude CLI was not found on PATH."), { code: "ENOENT" });
  }
  lastProblem = "";
  try {
    return await exec(cli.file, [...cli.prefixArgs, ...args], options);
  } catch (e) {
    if (!ctx && (e as NodeJS.ErrnoException).code === "ENOENT") cached = undefined; // moved or uninstalled since it was found
    throw e;
  }
}

/**
 * Extra text for the callers' "CLI not found" messages: empty unless the last run
 * found a `claude.cmd` it could not use, in which case it says which and why.
 */
export function claudeCliHint(): string {
  return lastProblem ? ` (${lastProblem})` : "";
}

/** Work out how to run `claude`. Reads the file system on Windows only; never runs anything. */
export async function resolveClaudeCli(ctx: ClaudeCliContext = {}): Promise<ClaudeCli> {
  if ((ctx.platform ?? process.platform) !== "win32") return { kind: "bare", file: "claude", prefixArgs: [] };

  const env = ctx.env ?? process.env;
  const dirs = pathDirs(envGet(env, "PATH") ?? "");
  const exts = new Set((envGet(env, "PATHEXT") || DEFAULT_PATHEXT).split(";").map((e) => e.trim().toLowerCase()));

  // A real executable anywhere on PATH wins over a .cmd launcher, as it does today
  // (execFile only ever found .exe), so nothing changes for a setup that already works.
  if (exts.has(".exe")) {
    for (const dir of dirs) {
      const file = path.join(dir, "claude.exe");
      if (await isFile(file)) return { kind: "exe", file, prefixArgs: [] };
    }
  }
  if (exts.has(".cmd")) {
    for (const dir of dirs) {
      const shim = path.join(dir, "claude.cmd");
      // The first launcher on PATH is the one the user's terminal runs; if it cannot be used, a later one is not tried.
      if (await isFile(shim)) return fromShim(shim, ctx.execPath ?? process.execPath);
    }
  }
  return { kind: "unresolved", file: "claude", prefixArgs: [], reason: "The claude CLI was not found on PATH." };
}

/** The launcher is only ever read as text. What it wraps must be a real file inside the launcher's own folder. */
async function fromShim(shim: string, execPath: string): Promise<ClaudeCli> {
  const dir = path.dirname(shim);
  const entry = (await entryFromPackage(path.join(dir, ...PACKAGE))) ?? (await entryFromShimText(shim, dir));
  const fail = (why: string): ClaudeCli => ({
    kind: "unresolved",
    file: "claude",
    prefixArgs: [],
    shim,
    reason: `Found ${shim} but ${why}. skillscout never runs .cmd files; reinstall Claude Code with npm or use the native installer.`,
  });
  if (!entry) return fail("could not find the program it wraps inside that folder");

  const ext = path.extname(entry).toLowerCase();
  if (ext === ".exe") return { kind: "exe", file: entry, prefixArgs: [], shim };
  if (ext === ".js" || ext === ".cjs" || ext === ".mjs" || (ext === "" && (await hasNodeShebang(entry)))) {
    return { kind: "node-script", file: execPath, prefixArgs: [entry], shim };
  }
  return fail(`it wraps ${entry}, which is neither a JavaScript file nor an .exe`);
}

/** `bin` from the package's own package.json: a string, or an object with a `claude` key. */
async function entryFromPackage(packageDir: string): Promise<string | undefined> {
  const text = await readSmall(path.join(packageDir, "package.json"), MAX_PACKAGE_JSON_BYTES);
  if (text === undefined) return undefined;
  let bin: unknown;
  try {
    bin = (JSON.parse(text) as { bin?: unknown } | null)?.bin;
  } catch {
    return undefined;
  }
  if (bin && typeof bin === "object") bin = (bin as Record<string, unknown>).claude;
  return typeof bin === "string" ? realFileInside(packageDir, bin) : undefined;
}

/**
 * Fallback for layouts where the package is not next to the launcher (pnpm, for one):
 * the quoted path the launcher starts, which npm's cmd-shim writes relative to the
 * launcher's own folder as "%dp0%\..." (older versions: "%~dp0\..."). Anything else,
 * or more than one candidate, is not guessed at.
 */
async function entryFromShimText(shim: string, shimDir: string): Promise<string | undefined> {
  const text = await readSmall(shim, MAX_SHIM_BYTES);
  if (text === undefined) return undefined;
  const targets = new Set<string>();
  for (const m of text.matchAll(/"%(?:~dp0|dp0%)[\\/]([^"%\r\n]+)"/gi)) {
    const rel = m[1] ?? "";
    if (!/(?:^|[\\/])node\.exe$/i.test(rel)) targets.add(rel);
  }
  if (targets.size !== 1) return undefined;
  return realFileInside(shimDir, [...targets][0] ?? "");
}

/**
 * `rel` under `baseDir` as a canonical path, or undefined unless it is a regular file
 * that is still inside `baseDir` once every link is followed. `rel` is untrusted text:
 * no absolute paths, no drive or stream colons, no `..`, with either slash.
 */
async function realFileInside(baseDir: string, rel: string): Promise<string | undefined> {
  if (!rel || rel.includes("\0") || rel.includes(":") || /^[\\/]/.test(rel)) return undefined;
  const segments = rel.split(/[\\/]+/).filter((s) => s !== "" && s !== ".");
  if (!segments.length || segments.includes("..")) return undefined;
  try {
    const base = await realpath(baseDir);
    const real = await realpath(path.join(base, ...segments));
    const back = path.relative(base, real);
    if (!back || back === ".." || back.startsWith(`..${path.sep}`) || path.isAbsolute(back)) return undefined;
    return (await stat(real)).isFile() ? real : undefined;
  } catch {
    return undefined;
  }
}

async function hasNodeShebang(file: string): Promise<boolean> {
  try {
    const handle = await open(file, "r");
    try {
      const { buffer, bytesRead } = await handle.read(Buffer.alloc(200), 0, 200, 0);
      return /^#![^\r\n]*\bnode\b/.test(buffer.subarray(0, bytesRead).toString("latin1"));
    } finally {
      await handle.close();
    }
  } catch {
    return false;
  }
}

async function readSmall(file: string, maxBytes: number): Promise<string | undefined> {
  try {
    const s = await stat(file);
    if (!s.isFile() || s.size > maxBytes) return undefined;
    return await readFile(file, "utf8");
  } catch {
    return undefined;
  }
}

async function isFile(file: string): Promise<boolean> {
  try {
    return (await stat(file)).isFile();
  } catch {
    return false;
  }
}

/** Windows environment names are case-insensitive (`Path`, `PATH`); an injected plain object is not. */
function envGet(env: Record<string, string | undefined>, name: string): string | undefined {
  if (env[name] !== undefined) return env[name];
  const key = Object.keys(env).find((k) => k.toUpperCase() === name);
  return key === undefined ? undefined : env[key];
}

/**
 * PATH entries in order. Empty and relative entries are dropped: they mean "the current
 * directory", which for skillscout is often a project folder it has no reason to trust.
 */
function pathDirs(value: string): string[] {
  const out: string[] = [];
  let current = "";
  let quoted = false;
  for (const ch of value) {
    if (ch === '"') quoted = !quoted;
    else if (ch === ";" && !quoted) {
      out.push(current);
      current = "";
    } else current += ch;
  }
  out.push(current);
  // On Windows "\dir" is absolute for Node but relative to the current drive, so ask for a drive or a UNC share.
  return out.filter((d) => path.isAbsolute(d) && (path.sep === "/" || /^(?:[a-zA-Z]:[\\/]|\\\\)/.test(d)));
}
