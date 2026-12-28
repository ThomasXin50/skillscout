#!/usr/bin/env node
// Prepares a release locally: bumps every version, checks, commits and tags. It never pushes.
//   npm run release 0.1.3        (or: patch | minor | major)
// Then `git push origin main v0.1.3` starts .github/workflows/release.yml, which publishes.
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";

const run = (cmd, args, opts = {}) => execFileSync(cmd, args, { stdio: "inherit", ...opts });
const out = (cmd, args) => execFileSync(cmd, args, { encoding: "utf8" }).trim();
const die = (msg) => {
  console.error(`release: ${msg}`);
  process.exit(1);
};

const pkg = JSON.parse(readFileSync("package.json", "utf8"));
const old = pkg.version;
const arg = process.argv[2];
if (!arg) die("usage: npm run release <version | patch | minor | major>");

const [ma, mi, pa] = old.split(".").map(Number);
const next =
  arg === "patch" ? `${ma}.${mi}.${pa + 1}` : arg === "minor" ? `${ma}.${mi + 1}.0` : arg === "major" ? `${ma + 1}.0.0` : arg.replace(/^v/, "");
if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(next)) die(`not a version: ${next}`);
if (next === old) die(`already at ${old}`);

if (out("git", ["rev-parse", "--abbrev-ref", "HEAD"]) !== "main") die("not on main");
if (out("git", ["status", "--porcelain"])) die("working tree has uncommitted changes; commit or stash them first");
if (out("git", ["tag", "--list", `v${next}`])) die(`tag v${next} already exists`);

const editJson = (path, fn) => {
  const d = JSON.parse(readFileSync(path, "utf8"));
  fn(d);
  writeFileSync(path, JSON.stringify(d, null, 2) + "\n");
};
editJson("package.json", (d) => (d.version = next));
editJson("server.json", (d) => {
  d.version = next;
  for (const p of d.packages ?? []) if (p.identifier === "skillscout") p.version = next;
});
editJson("plugin/.claude-plugin/plugin.json", (d) => {
  d.version = next;
  const args = d.mcpServers?.skillscout?.args ?? [];
  const i = args.indexOf(`skillscout@${old}`);
  if (i < 0) die(`plugin.json does not pin skillscout@${old}`);
  args[i] = `skillscout@${next}`;
});
editJson("plugin/hooks/hooks.json", (d) => {
  const hooks = d.hooks.SessionStart.flatMap((m) => m.hooks);
  if (!hooks.some((h) => h.command.includes(`skillscout@${old} `))) die(`hooks.json does not pin skillscout@${old}`);
  for (const h of hooks) h.command = h.command.split(`skillscout@${old} `).join(`skillscout@${next} `);
});
editJson(".claude-plugin/marketplace.json", (d) => {
  for (const p of d.plugins) if (p.name === "skillscout") p.version = next;
});
const readme = readFileSync("README.md", "utf8");
writeFileSync("README.md", readme.split(`skillscout@${old}`).join(`skillscout@${next}`));

run("npm", ["install", "--package-lock-only", "--ignore-scripts"]);
run("npm", ["run", "typecheck"]);
run("npm", ["test"]); // includes the check that every version agrees
run("npm", ["run", "build"]);

run("git", ["add", "package.json", "package-lock.json", "server.json", "plugin/.claude-plugin/plugin.json", "plugin/hooks/hooks.json", ".claude-plugin/marketplace.json", "README.md"]);
run("git", ["commit", "-m", `Release ${next}`]);
run("git", ["tag", "-a", `v${next}`, "-m", `v${next}`]);

console.log(`\nReady: v${next} is committed and tagged locally. To publish:\n  git push origin main v${next}\nthen approve the run in GitHub Actions (environment "release").`);
