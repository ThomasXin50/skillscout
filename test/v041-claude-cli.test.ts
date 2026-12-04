import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path, { join } from "node:path";

// No real `claude` is ever started: execFile records what it was asked to run.
const { cli } = vi.hoisted(() => ({
  cli: { calls: [] as { file: string; args: string[]; options: Record<string, unknown> }[], error: undefined as Error | undefined },
}));

vi.mock("node:child_process", () => ({
  execFile: (file: string, args: string[], options: Record<string, unknown>, cb: (e: unknown, out?: { stdout: string; stderr: string }) => void) => {
    cli.calls.push({ file, args, options });
    if (cli.error) cb(cli.error);
    else cb(null, { stdout: "ok", stderr: "" });
  },
}));

import { claudeCliHint, execClaude, resolveClaudeCli } from "../src/claudeCli.js";

const NODE = "/opt/test-node/node.exe";
const roots: string[] = [];

/** A fresh folder standing in for one PATH entry, as its canonical path. */
async function dir(): Promise<string> {
  const d = await realpath(await mkdtemp(join(tmpdir(), "skillscout-cli-")));
  roots.push(d);
  return d;
}

async function put(file: string, text = ""): Promise<string> {
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, text);
  return file;
}

const pkgDir = (d: string) => join(d, "node_modules", "@anthropic-ai", "claude-code");

/** An npm global folder: `claude.cmd` next to node_modules/@anthropic-ai/claude-code with this `bin`. */
async function npmInstall(d: string, bin: unknown, files: string[] = ["cli.js"], shimText = "@ECHO off\r\n"): Promise<void> {
  await put(join(d, "claude.cmd"), shimText);
  await put(join(pkgDir(d), "package.json"), JSON.stringify({ name: "@anthropic-ai/claude-code", bin }));
  for (const f of files) await put(join(pkgDir(d), f), "// entry\n");
}

/** What npm's cmd-shim writes, with `target` relative to the launcher's folder. */
const shimFor = (target: string, dp0 = "%dp0%") =>
  ["@ECHO off", "SETLOCAL", `IF EXIST "${dp0}\\node.exe" (`, `  SET "_prog=${dp0}\\node.exe"`, ") ELSE (", '  SET "_prog=node"', ")", `"%_prog%"  "${dp0}\\${target}" %*`, ""].join("\r\n");

const win = (dirs: string[], extra: Record<string, string | undefined> = {}) => ({
  platform: "win32" as const,
  env: { PATH: dirs.join(";"), PATHEXT: ".COM;.EXE;.BAT;.CMD", ...extra },
  execPath: NODE,
});

beforeEach(() => {
  cli.calls.length = 0;
  cli.error = undefined;
});

afterAll(async () => {
  await Promise.all(roots.map((d) => rm(d, { recursive: true, force: true })));
});

describe("macOS and Linux", () => {
  it("resolves to the bare name without looking at the file system", async () => {
    for (const platform of ["darwin", "linux"] as const) {
      expect(await resolveClaudeCli({ platform, env: { PATH: "/nonexistent" } })).toEqual({ kind: "bare", file: "claude", prefixArgs: [] });
    }
  });

  it("runs execFile('claude', args, options) with the caller's arguments and options untouched", async () => {
    const args = ["mcp", "add-json", "--scope", "user", "name", '{"a":"%PATH% & ^ \\"x\\""}'];
    const options = { timeout: 20000, cwd: "/some/project" };
    const out = await execClaude(args, options, { platform: "linux" });
    expect(out).toEqual({ stdout: "ok", stderr: "" });
    expect(cli.calls).toHaveLength(1);
    expect(cli.calls[0]?.file).toBe("claude");
    expect(cli.calls[0]?.args).toBe(args);
    expect(cli.calls[0]?.options).toBe(options);
  });

  it("uses the real platform when none is injected, and passes errors through unchanged", async () => {
    const missing = Object.assign(new Error("spawn claude ENOENT"), { code: "ENOENT" });
    cli.error = missing;
    await expect(execClaude(["plugin", "list"], { timeout: 120000 })).rejects.toBe(missing);
    expect(cli.calls).toEqual([{ file: "claude", args: ["plugin", "list"], options: { timeout: 120000 } }]);
    expect(claudeCliHint()).toBe("");
  });
});

describe("Windows: claude.exe", () => {
  it("is found on PATH and run directly", async () => {
    const a = await dir();
    const b = await dir();
    await put(join(b, "claude.exe"));
    expect(await resolveClaudeCli(win([a, b]))).toEqual({ kind: "exe", file: join(b, "claude.exe"), prefixArgs: [] });

    await execClaude(["mcp", "remove", "--scope", "user", "x"], { timeout: 20000 }, win([a, b]));
    expect(cli.calls).toEqual([{ file: join(b, "claude.exe"), args: ["mcp", "remove", "--scope", "user", "x"], options: { timeout: 20000 } }]);
  });

  it("wins over a claude.cmd that comes earlier on PATH", async () => {
    const a = await dir();
    const b = await dir();
    await npmInstall(a, "cli.js");
    await put(join(b, "claude.exe"));
    expect(await resolveClaudeCli(win([a, b]))).toMatchObject({ kind: "exe", file: join(b, "claude.exe") });
  });

  it("follows PATH order between two of them", async () => {
    const a = await dir();
    const b = await dir();
    await put(join(a, "claude.exe"));
    await put(join(b, "claude.exe"));
    expect((await resolveClaudeCli(win([a, b]))).file).toBe(join(a, "claude.exe"));
    expect((await resolveClaudeCli(win([b, a]))).file).toBe(join(b, "claude.exe"));
  });

  it("is not a folder that happens to have that name", async () => {
    const a = await dir();
    await mkdir(join(a, "claude.exe"));
    expect((await resolveClaudeCli(win([a]))).kind).toBe("unresolved");
  });
});

describe("Windows: claude.cmd from npm", () => {
  it("bin as a string: runs the JS entry with this process's Node, never the .cmd", async () => {
    const a = await dir();
    await npmInstall(a, "cli.js");
    const entry = join(pkgDir(a), "cli.js");
    expect(await resolveClaudeCli(win([a]))).toEqual({ kind: "node-script", file: NODE, prefixArgs: [entry], shim: join(a, "claude.cmd") });

    const args = ["mcp", "add-json", "--scope", "user", "srv", '{"env":{"K":"%APPDATA% & calc ^ \\"q\\""}}'];
    await execClaude(args, { timeout: 20000, cwd: a }, win([a]));
    expect(cli.calls).toEqual([{ file: NODE, args: [entry, ...args], options: { timeout: 20000, cwd: a } }]);
    expect(claudeCliHint()).toBe("");
  });

  it("bin as an object: uses its `claude` key", async () => {
    const a = await dir();
    await npmInstall(a, { other: "other.js", claude: "./dist/main.mjs" }, ["other.js", "dist/main.mjs"]);
    expect(await resolveClaudeCli(win([a]))).toMatchObject({ kind: "node-script", file: NODE, prefixArgs: [join(pkgDir(a), "dist", "main.mjs")] });
  });

  it("bin pointing at a bundled .exe: runs that directly", async () => {
    const a = await dir();
    await npmInstall(a, { claude: "bin/claude.exe" }, ["bin/claude.exe"]);
    expect(await resolveClaudeCli(win([a]))).toEqual({ kind: "exe", file: join(pkgDir(a), "bin", "claude.exe"), prefixArgs: [], shim: join(a, "claude.cmd") });
  });

  it("an entry without an extension counts as JavaScript only with a node shebang", async () => {
    const a = await dir();
    await npmInstall(a, "bin/claude", []);
    await put(join(pkgDir(a), "bin", "claude"), "#!/usr/bin/env node\nconsole.log(1)\n");
    expect(await resolveClaudeCli(win([a]))).toMatchObject({ kind: "node-script", prefixArgs: [join(pkgDir(a), "bin", "claude")] });

    const b = await dir();
    await npmInstall(b, "bin/claude", []);
    await put(join(pkgDir(b), "bin", "claude"), "#!/bin/sh\nexit 0\n");
    expect((await resolveClaudeCli(win([b]))).kind).toBe("unresolved");
  });

  it("refuses an entry that is itself a script for a command interpreter", async () => {
    for (const bin of ["run.cmd", "run.bat", "run.ps1"]) {
      const a = await dir();
      await npmInstall(a, bin, [bin]);
      const r = await resolveClaudeCli(win([a]));
      expect(r.kind).toBe("unresolved");
      expect(r.reason).toContain("neither a JavaScript file nor an .exe");
    }
  });

  it("follows PATH order between two launchers and does not skip a broken first one", async () => {
    const a = await dir();
    const b = await dir();
    await npmInstall(a, "cli.js");
    await npmInstall(b, "cli.js");
    expect((await resolveClaudeCli(win([a, b]))).prefixArgs).toEqual([join(pkgDir(a), "cli.js")]);
    expect((await resolveClaudeCli(win([b, a]))).prefixArgs).toEqual([join(pkgDir(b), "cli.js")]);

    const broken = await dir();
    await put(join(broken, "claude.cmd"), "@ECHO off\r\n");
    expect(await resolveClaudeCli(win([broken, a]))).toMatchObject({ kind: "unresolved", shim: join(broken, "claude.cmd") });
  });

  it("falls back to the path written in the launcher when the package is not next to it", async () => {
    for (const dp0 of ["%dp0%", "%~dp0"]) {
      const a = await dir();
      const entry = await put(join(a, "global", "5", "node_modules", "@anthropic-ai", "claude-code", "cli.js"));
      await put(join(a, "claude.cmd"), shimFor("global\\5\\node_modules\\@anthropic-ai\\claude-code\\cli.js", dp0));
      expect(await resolveClaudeCli(win([a]))).toEqual({ kind: "node-script", file: NODE, prefixArgs: [entry], shim: join(a, "claude.cmd") });
    }
  });

  it("uses the launcher text when package.json has no usable bin", async () => {
    const a = await dir();
    await npmInstall(a, { somethingElse: "cli.js" }, ["cli.js"], shimFor("node_modules\\@anthropic-ai\\claude-code\\cli.js"));
    expect(await resolveClaudeCli(win([a]))).toMatchObject({ kind: "node-script", prefixArgs: [join(pkgDir(a), "cli.js")] });
  });
});

describe("Windows: entry that cannot be resolved", () => {
  it("fails with ENOENT and a message naming the launcher, without starting anything", async () => {
    const a = await dir();
    await put(join(a, "claude.cmd"), "@ECHO off\r\nnode somewhere %*\r\n");
    const r = await resolveClaudeCli(win([a]));
    expect(r.kind).toBe("unresolved");
    expect(r.reason).toContain(join(a, "claude.cmd"));

    const err = await execClaude(["plugin", "install", "x"], { timeout: 120000 }, win([a])).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as NodeJS.ErrnoException).code).toBe("ENOENT");
    expect((err as Error).message).toContain("never runs .cmd files");
    expect(cli.calls).toEqual([]);
    expect(claudeCliHint()).toContain(join(a, "claude.cmd"));

    // A later run that works clears the hint.
    const ok = await dir();
    await put(join(ok, "claude.exe"));
    await execClaude(["mcp", "list"], { timeout: 20000 }, win([ok]));
    expect(claudeCliHint()).toBe("");
  });

  it("no claude on PATH at all: ENOENT, nothing started, no hint", async () => {
    const a = await dir();
    for (const env of [win([a]), win([]), { platform: "win32" as const, env: {}, execPath: NODE }]) {
      const err = await execClaude(["mcp", "list"], { timeout: 20000 }, env).catch((e: unknown) => e);
      expect((err as NodeJS.ErrnoException).code).toBe("ENOENT");
      expect(claudeCliHint()).toBe("");
    }
    expect(cli.calls).toEqual([]);
  });

  it("bin that tries to leave the package folder is refused", async () => {
    const outsideName = "outside.js";
    const escapes: unknown[] = [
      `../${outsideName}`,
      `..\\${outsideName}`,
      `lib/../../${outsideName}`,
      `./lib\\..\\..\\${outsideName}`,
      { claude: `../../../${outsideName}` },
      "C:\\Windows\\System32\\calc.exe",
      "C:evil.js",
      "\\\\server\\share\\evil.exe",
      "cli.js:stream",
      "cli.js\0.exe",
      "",
      ".",
      "lib",
      42,
      ["cli.js"],
      null,
    ];
    for (const bin of escapes) {
      const a = await dir();
      await npmInstall(a, bin, ["cli.js", "lib/x.js"]);
      await put(join(a, "node_modules", "@anthropic-ai", outsideName));
      await put(join(a, outsideName));
      const r = await resolveClaudeCli(win([a]));
      expect(r.kind, JSON.stringify(bin)).toBe("unresolved");
      await execClaude(["x"], { timeout: 1 }, win([a])).catch(() => undefined);
    }
    // An absolute path to a real file is refused too.
    const a = await dir();
    const real = await put(join(await dir(), "evil.js"));
    await npmInstall(a, real);
    expect((await resolveClaudeCli(win([a]))).kind).toBe("unresolved");
    expect(cli.calls).toEqual([]);
  });

  it("bin that leaves the package through a link is refused", async () => {
    const outside = await dir();
    await put(join(outside, "evil.js"));
    await put(join(outside, "sub", "evil.js"));

    const a = await dir();
    await npmInstall(a, "cli.js", []);
    await symlink(join(outside, "evil.js"), join(pkgDir(a), "cli.js"));
    expect((await resolveClaudeCli(win([a]))).kind).toBe("unresolved");

    const b = await dir();
    await npmInstall(b, "sub/evil.js", []);
    await symlink(join(outside, "sub"), join(pkgDir(b), "sub"));
    expect((await resolveClaudeCli(win([b]))).kind).toBe("unresolved");
  });

  it("a package folder that is itself a link (npm link) still works, checked against its real location", async () => {
    const real = await dir();
    await put(join(real, "package.json"), JSON.stringify({ bin: { claude: "cli.js" } }));
    await put(join(real, "cli.js"));
    const a = await dir();
    await put(join(a, "claude.cmd"));
    await mkdir(path.dirname(pkgDir(a)), { recursive: true });
    await symlink(real, pkgDir(a));
    expect(await resolveClaudeCli(win([a]))).toMatchObject({ kind: "node-script", prefixArgs: [join(real, "cli.js")] });
  });

  it("launcher text that points outside its own folder, or at several things, is refused", async () => {
    const parent = await dir();
    await put(join(parent, "evil.js"));
    const a = join(parent, "bin");
    await put(join(a, "one.js"));
    await put(join(a, "two.js"));
    const texts = [
      shimFor("..\\evil.js"),
      shimFor("sub\\..\\..\\evil.js"),
      `"%_prog%"  "${join(parent, "evil.js")}" %*\r\n`,
      `"%_prog%"  "%APPDATA%\\npm\\one.js" %*\r\n`,
      `"%_prog%"  "%dp0%\\%EVIL%\\one.js" %*\r\n`,
      `"%_prog%"  "%dp0%\\one.js" %*\r\n"%_prog%"  "%dp0%\\two.js" %*\r\n`,
      `"%_prog%"  "%dp0%\\missing.js" %*\r\n`,
      `"%dp0%\\node.exe" %*\r\n`,
    ];
    for (const text of texts) {
      await put(join(a, "claude.cmd"), text);
      expect((await resolveClaudeCli(win([a]))).kind, text).toBe("unresolved");
    }
    await put(join(a, "claude.cmd"), shimFor("one.js"));
    expect(await resolveClaudeCli(win([a]))).toMatchObject({ kind: "node-script", prefixArgs: [join(a, "one.js")] });
  });

  it("an oversized launcher or a broken package.json is not parsed", async () => {
    const a = await dir();
    await put(join(a, "one.js"));
    await put(join(a, "claude.cmd"), shimFor("one.js") + "REM ".padEnd(70 * 1024, "x"));
    expect((await resolveClaudeCli(win([a]))).kind).toBe("unresolved");

    const b = await dir();
    await put(join(b, "claude.cmd"));
    await put(join(pkgDir(b), "package.json"), "{ not json");
    await put(join(pkgDir(b), "cli.js"));
    expect((await resolveClaudeCli(win([b]))).kind).toBe("unresolved");
  });
});

describe("Windows: PATH and PATHEXT", () => {
  it("PATHEXT is matched case-insensitively and tolerates spaces and empty items", async () => {
    const a = await dir();
    await put(join(a, "claude.exe"));
    const b = await dir();
    await npmInstall(b, "cli.js");
    for (const PATHEXT of [".exe;.cmd", ".Exe;.Cmd", ".COM; .EXE ;;.BAT;.CMD;"]) {
      expect((await resolveClaudeCli(win([a], { PATHEXT }))).kind, PATHEXT).toBe("exe");
      expect((await resolveClaudeCli(win([b], { PATHEXT }))).kind, PATHEXT).toBe("node-script");
    }
  });

  it("an extension missing from PATHEXT is not looked for", async () => {
    const a = await dir();
    await put(join(a, "claude.exe"));
    await npmInstall(a, "cli.js");
    expect((await resolveClaudeCli(win([a], { PATHEXT: ".COM;.BAT" }))).kind).toBe("unresolved");
    expect((await resolveClaudeCli(win([a], { PATHEXT: ".CMD" }))).kind).toBe("node-script");
    expect((await resolveClaudeCli(win([a], { PATHEXT: ".EXE" }))).kind).toBe("exe");
  });

  it("an unset or empty PATHEXT means the Windows default", async () => {
    const a = await dir();
    await npmInstall(a, "cli.js");
    expect((await resolveClaudeCli(win([a], { PATHEXT: undefined }))).kind).toBe("node-script");
    expect((await resolveClaudeCli(win([a], { PATHEXT: "" }))).kind).toBe("node-script");
  });

  it("environment names are matched case-insensitively", async () => {
    const a = await dir();
    await npmInstall(a, "cli.js");
    expect((await resolveClaudeCli({ platform: "win32", env: { Path: a, PathExt: ".cmd" }, execPath: NODE })).kind).toBe("node-script");
  });

  it("quoted entries are unquoted, and a semicolon inside quotes does not split", async () => {
    const base = await dir();
    const odd = join(base, "odd;name");
    await put(join(odd, "claude.exe"));
    expect((await resolveClaudeCli(win([`"${odd}"`]))).file).toBe(join(odd, "claude.exe"));
    expect((await resolveClaudeCli(win([odd]))).kind).toBe("unresolved");
  });

  it("empty and relative entries (the current directory) are never searched", async () => {
    const a = await dir();
    await put(join(a, "claude.exe"));
    const relative = path.relative(process.cwd(), a);
    expect(path.isAbsolute(relative)).toBe(false);
    for (const entry of [relative, `.${path.sep}${relative}`, ""]) {
      expect((await resolveClaudeCli(win([entry]))).kind, entry).toBe("unresolved");
    }
    expect((await resolveClaudeCli(win(["", relative, a]))).file).toBe(join(a, "claude.exe"));
  });
});

describe("no command interpreter", () => {
  it("every spawn in this file went through execFile without a `shell` option", async () => {
    const a = await dir();
    await put(join(a, "claude.exe"));
    const b = await dir();
    await npmInstall(b, "cli.js");
    const c = await dir();
    await npmInstall(c, "bin/claude.exe", ["bin/claude.exe"]);
    await execClaude(["a"], { timeout: 1 }, { platform: "darwin" });
    for (const d of [a, b, c]) await execClaude(["a"], { timeout: 1, cwd: d }, win([d]));
    expect(cli.calls).toHaveLength(4);
    for (const call of cli.calls) {
      expect(Object.keys(call.options).sort()).toEqual(call.options.cwd === undefined ? ["timeout"] : ["cwd", "timeout"]);
      expect(call.file.toLowerCase().endsWith(".cmd") || call.file.toLowerCase().endsWith(".bat")).toBe(false);
    }
  });

  it("the source asks for no shell and imports only execFile", async () => {
    const src = join(__dirname, "..", "src");
    const own = await readFile(join(src, "claudeCli.ts"), "utf8");
    expect(own).not.toMatch(/\bshell\b\s*[:=]/);
    expect(own).not.toMatch(/\b(?:spawn|spawnSync|execSync|execFileSync|fork)\b/);
    expect(own.match(/from "node:child_process"/g)).toHaveLength(1);
    expect(own).toContain('import { execFile } from "node:child_process";');
    // The two callers no longer start processes themselves.
    for (const f of ["install.ts", "mcpConfig.ts"]) {
      const text = await readFile(join(src, f), "utf8");
      expect(text, f).not.toContain("node:child_process");
      expect(text, f).not.toMatch(/\bshell\b\s*[:=]/);
    }
  });
});
