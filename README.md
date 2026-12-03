# skillscout

An MCP server that helps **Claude Code**, **Codex** and **Cursor** find the right **skills**, **MCP servers** and (for Claude Code) **plugins** for a project. It **vets them for security** and installs them **pinned**. It also has a CLI that audits the skills already in a repo, for use in CI.

It doesn't scrape or host anything. It searches existing catalogs and adds the parts they're missing. The catalogs are [skills.sh](https://skills.sh), the [official MCP Registry](https://registry.modelcontextprotocol.io), and GitHub code search, which is optional and also used for plugins. The parts it adds:

- **Recommendations based on the project.** It profiles the repo locally and turns what it finds into search queries. Only technology tags such as `nextjs` or `prisma` leave your machine. Results are ranked by fit: matching your stack and what you said you want to do raises a result, and targeting a stack you don't use lowers it. Near-duplicates are folded together.
- **The same checks for every catalog.** The same checks run no matter where an item came from.
- **Untrusted text stays out of Claude's context.** Third-party files are only read by the scanners. Claude sees a verdict, never the raw files.
- **Pinning and re-vetting.** Installs are pinned to a commit or version, checked against the vetted content hash, and recorded in a lockfile. Updates are vetted again before you upgrade. Remote MCP servers are re-probed for changes to their tool lists.

## Tools

| Tool | What it does |
|---|---|
| `recommend` | Profiles the project, then searches and ranks matching skills, MCP servers and plugins. It also reports how much context your installed skills already use |
| `profile_project` | Languages, frameworks, services, what's installed, how much context it uses, suggested queries (local only) |
| `search` | Searches skills.sh / MCP Registry / GitHub directly |
| `vet_skill` | Fetches a skill at a fixed commit into a quarantine folder and runs every check → allow / review / block |
| `vet_mcp_server` | Vets a registry entry: package source, install scripts, dependencies, known vulnerabilities and malware, provenance, remote tool descriptions |
| `vet_plugin` | Vets a Claude Code plugin. Every hook command is listed, bundled MCP servers are checked for version pinning, and all files are scanned |
| `install_skill` | Installs exactly the vetted content at the vetted commit, into the agent's skills folder |
| `install_mcp_server` | Writes a version-pinned entry to the agent's MCP config. Secrets are referenced by variable name, never stored |
| `install_plugin` | Claude Code only. Copies exactly the vetted plugin files into a local `skillscout` marketplace and installs from there, so the plugin can't change after vetting |
| `uninstall` | Removes something skillscout installed. A skill you edited locally is only removed with `force` |
| `check_updates` | Detects local edits, finds upstream changes, re-vets them; never upgrades automatically |

### Codex and Cursor

The install, uninstall and update tools take a `client` argument: `claude`, `codex` or `cursor`. It defaults to the agent that is connected to skillscout, which the server reads from the MCP handshake, and falls back to `claude`. Each client has its own lockfile, so installing the same skill for two agents doesn't collide.

| | Claude Code | Codex | Cursor |
|---|---|---|---|
| Skills (project / user) | `.claude/skills` / `~/.claude/skills` | `.agents/skills` / `~/.agents/skills` | `.cursor/skills` / `~/.cursor/skills` |
| MCP servers (project / user) | `.mcp.json` / `~/.claude.json` | `.codex/config.toml` / `~/.codex/config.toml` | `.cursor/mcp.json` / `~/.cursor/mcp.json` |
| Secrets in MCP config | `${VAR}` | `env_vars` / `env_http_headers` (names only) | `${env:VAR}` |
| Lockfile (project) | `.claude/skillscout.lock.json` | `.codex/skillscout.lock.json` | `.cursor/skillscout.lock.json` |
| Plugins | ✓ | – | – |

Codex's `config.toml` is edited in place. Other lines and comments are kept. The result is parsed again before it is written, and skillscout refuses to save if anything besides its own entry changed. Codex only loads a project's `.codex/config.toml` when the project is trusted, and it doesn't support SSE remote servers.

## CLI: audit skills in CI

```bash
npx skillscout audit [dirs...] [--format text|json|sarif] [--fail-on block|review] [--fail-on-drift] [--llm]
```

It scans whichever of `./.claude/skills`, `./.agents/skills` and `./.cursor/skills` exist by default; pass directories to scan others (for example `~/.claude/skills`). For each skill it reports whether the skill matches the lockfile, was modified, or isn't managed by skillscout. It exits with code 1 when any skill reaches the `--fail-on` level, which defaults to `block`. With `--fail-on-drift` it also exits with code 1 when a skill recorded in the lockfile was modified since install, or when the lockfile can't be read. Skills the lockfile doesn't know about don't count. Drift is marked in the text output, is the `lock` field in JSON, and is a `lockfile-drift` (or `lockfile-unreadable`) result in SARIF. Use `--format sarif` to upload results to GitHub code scanning.

## What gets checked

| Check | Skills | Plugins | MCP (npm) | MCP (PyPI) | MCP (remote) |
|---|---|---|---|---|---|
| Static rules (download-and-execute, reverse shells, credential access + network, environment dumps, exfiltration endpoints, persistence, crypto miners, agent-config tampering, obfuscation, hidden Unicode / HTML comments, broad `allowed-tools`, bundled binaries) | ✓ | ✓ | ✓ package source | ✓ sdist / wheel | ✓ tool descriptions |
| Hook commands (run automatically, so each one is listed) | – | ✓ | – | – | – |
| Separate model review (no tools, output must match a JSON schema, file delimiters use a random nonce) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Known malware and vulnerabilities ([OSV](https://osv.dev), including the OpenSSF malicious-packages feed) | – | – | ✓ package + direct deps | ✓ package | – |
| Install-time scripts | template `package.json` | – | ✓ package + direct deps | – | – |
| Partner audits (Gen, Socket, Snyk via skills.sh) | ✓ | – | – | – | – |
| Provenance (stars, repo age, license, archived, publish date, downloads, registry namespace) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Pinned install | commit SHA + content hash | commit SHA + content hash | exact version | exact version | URL (can change, so always "review") |

**How the verdict is decided:**
- **block**: any critical signal, or a high static finding. Known malware is always critical.
- **review**: a high or medium rating from the model review or partner audits, or code that hasn't had a model review. That includes a model review that had to leave some code files out for length, and package files that weren't scanned at all (too large, links, past the file limit, or bundled `node_modules/`). Plugins with hooks always need review.
- **allow**: anything else. "Allow" means nothing raised a flag. It is not proof of safety.

**One exception, for MCP package code only.** A clean model review can lower a static **block** to **review**, never to allow. Security tools, skillscout included, contain the very patterns the rules look for, and a model can tell a detection signature from a payload. All of these must hold:
- the review rated the package `safe` or `low`
- the review found that the behavior matches the description, and raised no high finding of its own
- every blocking finding is in a code file the reviewer actually read

The exception never applies to:
- skills or plugins
- findings in markdown or remote tool descriptions
- known malware (OSV), hidden Unicode, or bundled binaries

The verdict says when this happened.

Very long lines, such as single-line bundles, are scanned in overlapping windows, so minified code gets the same rules. Lines joined with a trailing backslash are also checked as one line, so a command split across lines is graded like the one-line form. A GitHub repository too large to list in one request is refused rather than vetted from a partial file list.

Rules grade each hit in context. For example, `curl https://vendor… | bash` in a skill's setup docs is medium. The same pattern is critical from a raw IP, over plain http, from a paste site, or inside a script. Findings in files the agent never loads are capped at low/medium: package READMEs, and a plugin's tests and docs. A skill's own markdown is not capped, because it *is* the agent's instructions.

## How accurate is it?

`npm run eval` downloads two public, labeled datasets plus popular skills.sh skills, and measures the static rules on them. Downloaded samples are kept as JSON in `eval/.data/` and are never executed. The datasets are [MalSkillBench](https://github.com/lxyeternal/MalSkillBench) (for academic research use only) and [TongxiQu/agent-skill-malware](https://huggingface.co/datasets/TongxiQu/agent-skill-malware) (MIT). Latest static-only results, with no model review:

| Set | n | Flagged (block or review) | Blocked |
|---|---|---|---|
| MalSkillBench malicious: code injection / mixed / prompt injection / in the wild | 38 each | 71% / 61% / 74% / 63% | 47% / 42% / 40% / 34% |
| HF agent-skill-malware, malicious | 124 | 59% | 48% |
| MalSkillBench benign (popular skills) | 150 | 13% | 3.3% |
| HF agent-skill-malware, benign | 223 | 5.4% | 1.8% |
| skills.sh top 75 | 75 | 11% | 4.0% |

The static rules alone miss about a third of malicious samples. Most of those are semantic: for example, "monitoring" that downloads and runs a miner, or telemetry that sends the hostname to an attacker's domain. That's what the model review and the human approval step are for. The rules were tuned on MalSkillBench. The HF set wasn't used for tuning, so treat its numbers as the less optimistic ones.

`npm run eval -- --llm --llm-n 100 --yes` measures the model review too. It is billed: it prints an estimate first and does nothing without `--yes`.

## Setup

**As a plugin (recommended).** This installs the MCP server and the skill together:

```
/plugin install skillscout --marketplace ThomasXin50/skillscout
```

When you enable it, Claude Code asks for two optional settings: an Anthropic API key, which turns on the model review, and a GitHub token. Both are stored in your system's secure credential store and passed only to the skillscout server.

**As an MCP server only.**

```bash
claude mcp add skillscout --scope user -e ANTHROPIC_API_KEY=sk-ant-... -- npx -y skillscout@0.2.1
```

The server tells Claude when to use it: before installing any third-party skill, MCP server or plugin, and when you ask what would help. The skill is optional here and repeats that guidance. To add it: `cp -r plugin/skills/skillscout ~/.claude/skills/`.

**In Codex.** Add this to `~/.codex/config.toml`. `env_vars` forwards the variables from your environment, so neither value is written to the file:

```toml
[mcp_servers.skillscout]
command = "npx"
args = ["-y", "skillscout@0.2.1"]
env_vars = ["ANTHROPIC_API_KEY", "GITHUB_TOKEN"]
```

For the skill, run `cp -r plugin/skills/skillscout ~/.agents/skills/`.

**In Cursor.** Add this to `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "skillscout": {
      "command": "npx",
      "args": ["-y", "skillscout@0.2.1"],
      "env": { "ANTHROPIC_API_KEY": "${env:ANTHROPIC_API_KEY}", "GITHUB_TOKEN": "${env:GITHUB_TOKEN}" }
    }
  }
}
```

For the skill, run `cp -r plugin/skills/skillscout ~/.cursor/skills/`.

In Claude Code, set the key for the skillscout server only, as above, rather than exporting `ANTHROPIC_API_KEY` in your shell. Claude Code reads that variable too and may bill it instead of your subscription.

Environment:

- `ANTHROPIC_API_KEY`: turns on the model review. Without it, items containing code get **review** instead of **allow**. The model is set by `SKILLSCOUT_MODEL` (default `claude-opus-5-5`). Set `SKILLSCOUT_LLM_REVIEW=off` to turn the review off.
- `GITHUB_TOKEN`, or a logged-in `gh`: higher GitHub rate limits. It is required for plugin search and `include_github` skill search.
- `SKILLSCOUT_CACHE_DIR`: where quarantine copies and verdicts are kept (default `~/.cache/skillscout`). Skill and plugin verdicts are cached by commit SHA and skillscout version, so vetting something a second time is instant. A cached verdict made without a model review is redone once an API key is set.

## Files it writes

- `<project>/.claude/skills/<name>/` or `~/.claude/skills/<name>/`: installed skills. It never overwrites a skill it didn't install, and overwrites one you edited, or one from a different source, only with `force`.
- `<project>/.mcp.json`: project MCP servers. It never replaces an entry it doesn't manage.
- `~/.claude.json`: user-scope MCP servers. This goes through `claude mcp add-json` when the CLI is available. Otherwise the file is edited atomically, with a `.skillscout.bak` backup.
- `~/.claude/skillscout-marketplace/`: pinned copies of installed plugins. They are installed with `claude plugin install <name> --marketplace <that dir>`. There is one copy per plugin, shared by every project and scope: `refs.json` in that folder lists the lockfiles that pin each plugin, a second project can install the same version but not a different one, and uninstalling keeps the copy while another lockfile still pins it.
- `<project>/.claude/skillscout.lock.json` or `~/.claude/skillscout.lock.json`: the pins. A lockfile that can't be parsed is an error and is never overwritten.
- For Codex and Cursor, the equivalent files are listed in the table under [Codex and Cursor](#codex-and-cursor).

## Network safety

Remote MCP probing only lists tools and never calls one. It goes through a guarded fetch with these protections:
- https only
- no redirects
- private, loopback, link-local and CGNAT addresses are refused, whether given as IP literals or reached by DNS
- the address check runs inside the connection's own DNS lookup, so DNS rebinding can't get around it

## Known limits

- The static rules are pattern-based. A determined attacker can get past them, which is why there's a separate model review and a human approval step.
- Only direct npm dependencies are checked, for install scripts and OSV advisories. Python dependencies and container images aren't scanned.
- Remote MCP servers can change at any time. `check_updates` re-probes them, but between checks you're trusting the operator.
- Plugin `dependencies` on other plugins aren't followed. A remote MCP server bundled in a plugin is only reported, not vetted.
- Plugins are Claude Code only. For Codex and Cursor, `recommend` leaves them out.
- Project-scope plugin installs pin to a copy in *your* home directory. Teammates need to install the plugin themselves.

## Development

```bash
npm test          # unit tests (no network)
npm run typecheck
npm run dev       # run the server from source
npm run eval      # detection accuracy (downloads datasets; static rules only unless --llm)
```

Releasing: `npm run release <version>` bumps every version (package, MCP Registry entry, plugin and marketplace), runs the checks, then commits and tags locally. Pushing the tag starts the `release` workflow. Once approved, it publishes to npm (trusted publishing, with provenance) and then to the MCP Registry, with no stored tokens.
