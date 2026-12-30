# skillscout

An MCP server that helps **Claude Code**, **Codex** and **Cursor** find the right **skills**, **MCP servers** and (for Claude Code) **plugins** for a project. It **vets them for security** and installs them **pinned**. It also has a CLI that audits the skills already in a repo, for use in CI.

It doesn't scrape or host anything. It searches existing catalogs and adds the parts they're missing. The catalogs are [skills.sh](https://skills.sh), the [official MCP Registry](https://registry.modelcontextprotocol.io), and GitHub code search, which is optional and also used for plugins. The parts it adds:

- **Recommendations based on the project.** It profiles the repo locally and turns what it finds into search queries. Only technology tags such as `nextjs` or `prisma`, the name of the main language, and any `extra_queries` the agent passes (sent verbatim) leave your machine. File contents, paths and project names don't. Results are ranked by fit: matching your stack and what you said you want to do raises a result, and targeting a stack you don't use lowers it. Near-duplicates are folded together.
- **The same checks for every catalog.** The same checks run no matter where an item came from.
- **Untrusted text stays out of Claude's context.** Third-party files are only read by the scanners. Claude sees a verdict, never the raw files.
- **Pinning and re-vetting.** Installs are pinned to a commit or version, checked against the vetted content hash, and recorded in a lockfile. Updates are vetted again before you upgrade. Remote MCP servers are re-probed for changes to their tool lists.

## Background suggestions (plugin)

Installed as a Claude Code plugin, skillscout also works on its own. At the start of each session a hook checks for saved suggestions for the project. The first time, and again when the project's stack or what you have installed changes (or after 14 days), it starts a background job and the session starts as usual. That job profiles the project and searches the catalogs. It keeps only skills and MCP servers whose own description names one of the project's frameworks or services and nothing it doesn't use, leaves out anything already installed (skills inside your plugins included), skills on a topic an installed skill already covers, and items few people use (under 1,000 skills.sh installs or weekly npm downloads, or no usage data), vets up to five, and saves up to three that aren't blocked, along with any updates to things skillscout installed.

In the next session Claude gets them as a short note: what each one is, why it fits, its verdict, the reasons and the exact pin. Claude is told to ask you once, after your first request, and to install only what you approve, through the same install tools and approval forms. Nothing is ever installed by the background job, and nothing is offered twice for the same project. Plugins are never suggested this way, because they can run hooks.

- The background job sends the same technology tags as `recommend`, and nothing else from the project.
- The model review is off in the background, so it never spends API credit on its own. Set `SKILLSCOUT_AUTO_LLM=on` to turn it on.
- If a catalog can't be searched (offline, rate limited), nothing is suggested and the job tries again after an hour.
- Set `SKILLSCOUT_AUTO=off` (for example in the `env` block of `~/.claude/settings.json`) to turn the whole thing off.
- Saved suggestions live in `<cache>/suggest/`, one JSON file per project.

## Tools

| Tool | What it does |
|---|---|
| `recommend` | Profiles the project, then searches and ranks matching skills, MCP servers and plugins. Returns up to 8 per kind by default. It also reports how much context your installed skills, including those inside plugins, already use |
| `profile_project` | Languages, frameworks, services, what's installed, how much context it uses, suggested queries (local only) |
| `search` | Searches skills.sh / MCP Registry / GitHub directly. Queries are sent verbatim; plugins are Claude Code only |
| `vet_skill` | Fetches a skill at a fixed commit into a quarantine folder and runs every check → allow / review / block |
| `vet_mcp_server` | Vets a registry entry: package source, install scripts, dependencies, known vulnerabilities and malware, provenance, remote tool descriptions |
| `vet_plugin` | Vets a Claude Code plugin. Every hook is listed: shell commands, HTTP hooks that send data to a URL, prompt and agent hooks, and hooks declared in frontmatter. Bundled MCP and language (LSP) servers are checked for version pinning, and all files are scanned |
| `install_skill` | Installs exactly the vetted content at the vetted commit, into the agent's skills folder. Replaces a skill you edited, or one from a different source, only with `overwrite` |
| `install_mcp_server` | Writes a version-pinned entry to the agent's MCP config. Secrets are referenced by variable name, never stored |
| `install_plugin` | Claude Code only. Copies exactly the vetted plugin files into a local `skillscout` marketplace and installs from there, so the plugin can't change after vetting |
| `uninstall` | Removes something skillscout installed. A skill you edited locally is only removed with `force`. An MCP server you already removed from the config by hand just has its lockfile record cleared |
| `check_updates` | Detects local edits (skills and pinned plugin copies), finds upstream changes, re-vets only what changed, and shows the verdict recorded at install next to the new one; never upgrades automatically |

The install tools take three approval flags, and each does one thing. `acknowledge_risk` is required to install an item whose verdict is **review**. `force` is required to install a **block** item and does nothing else. `overwrite` replaces a skill you edited locally, a skill from a different source, or a leftover plugin copy, and waives no verdict. The agent is told to set each one only after you've said yes to that item.

If your client supports MCP elicitation, skillscout asks you itself, in a form showing the item, the verdict and the top reasons, whenever one of these approvals is needed. Your answer decides, and a no can't be overridden by a flag. A **block** still needs `force` from the agent first, and then your yes in the form. If the form is dismissed or can't be shown (for example in `claude -p`), nothing is installed, and the agent is told you haven't answered rather than that you said no.

If you'd rather not get a form each time, you can let the agent approve **review** items itself. Tick "Stop asking for review items this session" in the form, or turn it on for good with the plugin's "Let the agent approve installs" setting in `/config` (`SKILLSCOUT_AGENT_APPROVAL=on` without the plugin). The agent is then told to go ahead only with items you said yes to in chat, or when you told it to choose for you, and to report what it installed. skillscout can't check what you said in chat, so this relies on the agent following that. It is off by default and no tool argument can turn it on. **Block** items and overwriting your edits always go to the form.

Skills and plugins are installed by copying exactly the files that were vetted, so they must be fetched whole. skillscout fetches up to 2,000 files, 1 MB a file and 30 MB in all, taking `SKILL.md`, manifests and code before docs and docs before assets. An item that is still over those limits, or that contains symlinks, gets **block** with an "Incomplete" reason, and the install tools refuse it whatever the flags, rather than install a partial copy.

A project-scope install is refused when the project folder is your home folder or a filesystem root, which is what you get when the server starts outside a project. Pass `project_dir`, or use user scope.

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

It also checks the project's MCP servers in `.mcp.json`, `.cursor/mcp.json` and `.codex/config.toml`. A server pinned in the lockfile is `modified` when its command, package version or URL changed, and `missing` when it's gone; both count for `--fail-on-drift`. A server that runs `npx`, `uvx` or similar with an unversioned package gets **review** (`unpinned-mcp-package`). JSON results carry `kind` (`skill` or `mcp`).

Unknown options and directories that don't exist exit with code 2. Symlinked skill folders are reported (**review**) and never followed.

## What gets checked

| Check | Skills | Plugins | MCP (npm) | MCP (PyPI) | MCP (remote) |
|---|---|---|---|---|---|
| Static rules (download-and-execute, reverse shells, credential access + network, environment dumps, exfiltration endpoints, persistence, crypto miners, agent-config tampering, credential files sent in one command, instructions to fetch a URL and follow it, obfuscation, short encoded payloads (decoded and scanned again), hidden Unicode / HTML comments (including unterminated and markdown reference-link comments), look-alike letters from other scripts, broad `allowed-tools`, bundled binaries) | ✓ | ✓ | ✓ package source (the tarball is verified against the registry's integrity hash) | ✓ the pure-Python wheel when there is one (verified against PyPI's sha256), else the sdist | ✓ server instructions and full tool definitions |
| Hooks of every type (they run automatically, so each one is listed) | – | ✓ | – | – | – |
| Bundled MCP and LSP server commands (pinning; LSP commands listed) and `allowed-tools` in command and agent frontmatter | – | ✓ | – | – | – |
| Separate model review (no tools, output must match a JSON schema, the files and the stated name and description sit inside delimiters with a random nonce) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Known malware and vulnerabilities ([OSV](https://osv.dev), including the OpenSSF malicious-packages feed) | – | – | ✓ package + direct, optional and peer deps | ✓ package; direct deps checked for malware by name | – |
| Release history (a publisher who never published the package before, provenance dropped since an earlier version, released under 72 hours ago) | – | – | ✓ | ✓ release age | – |
| Install config safety (registry values can't put `${VAR}` expansion, extra options or a non-https URL into your MCP config) | – | – | ✓ | ✓ | ✓ |
| Install-time scripts | template `package.json` | – | ✓ package + direct deps, and native builds (`binding.gyp`) | – | – |
| Partner audits (Gen, Socket, Snyk via skills.sh) | ✓ | – | – | – | – |
| Provenance (stars, repo age, license, archived, publish date, downloads, registry namespace) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Pinned install | commit SHA + content hash | commit SHA + content hash | exact version | exact version | URL (can change, so always "review") |

**How the verdict is decided:**
- **block**: any critical signal, or a high static finding. Known malware is always critical, including a PyPI dependency that is malicious in every version. So is a registry entry that would put an unsafe value into your MCP config: it gets no install plan at all, so it can't be installed even with `force`. An npm dependency fetched from a git repository, URL or path is high. A critical finding from the model review counts even if the model's overall rating was lower.
- **review**: a high or medium rating from the model review or partner audits, or code that hasn't had a model review. The model review's rating is its stated risk or its most severe finding, whichever is higher. These also force review:
  - the model review found injected or hidden instructions, at any severity
  - the model review says the item both reads credentials and has network access
  - the model review failed with an error (for example a rate limit)
  - the model review had to leave files out for length: any file for skills, plugins and remote servers, code files for MCP packages
  - package files weren't scanned at all (too large, links, past the file limit, bundled `node_modules/`, or an archive that couldn't be read to the end), or the package has more than 60 direct dependencies
  - an MCP server asks for a credential your shell may already hold (for example `GITHUB_TOKEN`, `AWS_*`, `ANTHROPIC_*`)
  - the OSV lookup failed, or any known vulnerability in the package or a direct dependency (only OSV malware entries block)
  - a remote server lists more tools than the probe reads (500)
  - npm: a publisher who never published the package before, provenance dropped since an earlier version, or a native build on install; npm or PyPI: a release less than 72 hours old
  - PyPI: a download that fails PyPI's sha256, a release with only platform-specific wheels (the scanned file may not be the one installed), or a direct dependency with malicious versions on record

  Plugins with hooks always need review, including HTTP, prompt and agent hooks and hooks declared in frontmatter, and so does a plugin whose hooks, MCP or LSP config file is missing or unreadable.
- **allow**: anything else. "Allow" means nothing raised a flag. It is not proof of safety.

**One exception, for MCP package code only.** A clean model review can lower a static **block** to **review**, never to allow. Security tools, skillscout included, contain the very patterns the rules look for, and a model can tell a detection signature from a payload. All of these must hold:
- the review rated the package `safe` or `low`
- the review found that the behavior matches the description, raised no high finding of its own, and found no injected or hidden instructions
- every blocking finding is in a code file the reviewer actually read

The exception never applies to:
- skills or plugins
- findings in markdown or remote tool descriptions
- known malware (OSV), hidden Unicode, or bundled binaries

The verdict says when this happened.

Very long lines, such as single-line bundles, are scanned in overlapping windows, so minified code gets the same rules. Lines joined with a trailing backslash are also checked as one line, so a command split across lines is graded like the one-line form. A GitHub repository too large to list in one request is refused rather than vetted from a partial file list.

Rules grade each hit in context. For example, `curl https://vendor… | bash` in a skill's setup docs is medium. The same pattern is critical from a raw IP, over plain http, from a paste site, or inside a script. Findings in files the agent never loads are capped at low/medium: package READMEs, and a plugin's tests and docs. A plugin file is never capped if the manifest declares it (or its folder) as a component, or if a hook, MCP server or LSP server command points at it, directly or through a script it runs. A skill's own markdown is not capped, because it *is* the agent's instructions. Instruction rules also cover Cursor `.mdc` rules, YAML/TOML/JSON config and extensionless files such as `AGENTS`.

More examples of grading in context:
- A `/dev/tcp` port check is medium; a shell wired to `/dev/tcp` is critical.
- A Slack, Discord or Telegram webhook is medium unless it carries a real-looking token.
- In docs, `sudo` for package installs and service control is low, and credential paths are low unless the line reads or sends them. A warning *against* `--dangerously-skip-permissions` is low.
- Copying a skill into `~/.claude/skills` is medium; writing settings, hooks or user-level MCP config is high.
- Credentials plus network in one file blocks only for credential files, browser stores or an environment dump. A named API key or the hostname plus network is medium, and only next to a raw IP, paste site or webhook host.

Rules match text with invisible characters removed and NFKC-normalised, so math-alphabet and fullwidth letters don't slip past. Hidden Unicode covers bidi controls, zero-width and tag characters, variation selectors, and blank fillers (Hangul, Braille). Ordinary emoji (ZWJ sequences, a single variation selector, skin tones, flags) are not flagged. Text spelled in invisible tag characters is decoded, shown in the finding, and scanned by the same rules. A hit in hidden or encoded text is reported as `decoded:<rule>`, one severity higher, and is never lowered by the model review. Up to 2,000 encoded-looking tokens and 100 decoded strings are checked per file.

## How accurate is it?

`npm run eval` downloads two public, labeled datasets plus popular skills.sh skills, and measures the static rules on them. Downloaded samples are kept as JSON in `eval/.data/` and are never executed. The datasets are [MalSkillBench](https://github.com/lxyeternal/MalSkillBench) (for academic research use only) and [TongxiQu/agent-skill-malware](https://huggingface.co/datasets/TongxiQu/agent-skill-malware) (MIT). Latest static-only results, with no model review:

| Set | n | Flagged (block or review) | Blocked |
|---|---|---|---|
| MalSkillBench malicious: code injection / mixed / prompt injection / in the wild | 38 each | 71% / 61% / 74% / 66% | 39% / 42% / 42% / 32% |
| HF agent-skill-malware, malicious | 124 | 59% | 48% |
| MalSkillBench benign (popular skills) | 150 | 12% | 3.3% |
| HF agent-skill-malware, benign | 223 | 3.6% | 1.8% |
| skills.sh top 75 | 75 | 9.3% | 4.0% |

The static rules alone miss about a third of malicious samples. Most of those are semantic: for example, "monitoring" that downloads and runs a miner, or telemetry that sends the hostname to an attacker's domain. That's what the model review and the human approval step are for. The rules were tuned on MalSkillBench. The HF set wasn't used for tuning, so treat its numbers as the less optimistic ones.

If the model review names a file it wasn't shown, its finding is kept, but the location is replaced with "(not a reviewed file)".

`npm run eval -- --llm --llm-n 100 --yes` measures the model review too. It is billed: it prints an estimate first and does nothing without `--yes`.

## Setup

**As a plugin (recommended).** This installs the MCP server and the skill together:

```
/plugin install skillscout --marketplace ThomasXin50/skillscout
```

When you enable it, Claude Code asks for three optional settings: an Anthropic API key, which turns on the model review, a GitHub token, and whether the agent may approve **review** items without a form. The key and token are stored in your system's secure credential store and passed only to the skillscout server.

**As an MCP server only.**

```bash
claude mcp add skillscout --scope user -e ANTHROPIC_API_KEY=sk-ant-... -- npx -y skillscout@0.5.0
```

The server tells Claude when to use it: before installing any third-party skill, MCP server or plugin, and when you ask what would help. The skill is optional here and repeats that guidance. To add it: `cp -r plugin/skills/skillscout ~/.claude/skills/`.

**In Codex.** Add this to `~/.codex/config.toml`. `env_vars` forwards the variables from your environment, so neither value is written to the file:

```toml
[mcp_servers.skillscout]
command = "npx"
args = ["-y", "skillscout@0.5.0"]
env_vars = ["ANTHROPIC_API_KEY", "GITHUB_TOKEN"]
```

For the skill, run `cp -r plugin/skills/skillscout ~/.agents/skills/`.

**In Cursor.** Add this to `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "skillscout": {
      "command": "npx",
      "args": ["-y", "skillscout@0.5.0"],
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
- `SKILLSCOUT_AGENT_APPROVAL`: `on` lets the agent approve **review** items without a form (default off).
- `SKILLSCOUT_CACHE_DIR`: where quarantine copies and verdicts are kept (default `~/.cache/skillscout`). For MCP packages, the model review is reused for the same package file and skillscout version, while registry and advisory lookups always run again; remote servers are never reused. Skill and plugin verdicts are cached by commit SHA and skillscout version, so vetting something a second time is instant. A cached verdict made without a model review is redone once an API key is set.

## Files it writes

- `<project>/.claude/skills/<name>/` or `~/.claude/skills/<name>/`: installed skills. It never overwrites a skill it didn't install, and overwrites one you edited, or one from a different source, only with `overwrite`.
- `<project>/.mcp.json`: project MCP servers. It never replaces an entry it doesn't manage.
- `~/.claude.json`: user-scope MCP servers. This goes through `claude mcp add-json` when the CLI is available. Otherwise the file is edited atomically, with a `.skillscout.bak` backup.
- `~/.claude/skillscout-marketplace/`: pinned copies of installed plugins. They are installed with `claude plugin install <name> --marketplace <that dir>`. There is one copy per plugin, shared by every project and scope: `refs.json` in that folder lists the lockfiles that pin each plugin, a second project can install the same version but not a different one, and uninstalling keeps the copy while another lockfile still pins it.
- `<project>/.claude/skillscout.lock.json` or `~/.claude/skillscout.lock.json`: the pins. A lockfile that can't be parsed is an error and is never overwritten. An entry has `forced: true` when a blocked item was installed with `force`. Installs run one at a time and every state file is written atomically, so installing several items at once keeps every entry. For project scope, commit the lockfile together with the installed skill folder or MCP config, so teammates get the same pinned content; the install result names the paths.
- A symlinked config file or lockfile (for example from a dotfiles repo) is followed: the link stays and its target is rewritten. `.skillscout.bak` backups are made only for user-scope config files, next to the link, never for project files.
- For Codex and Cursor, the equivalent files are listed in the table under [Codex and Cursor](#codex-and-cursor).

## Network safety

Remote MCP probing reads the server's instructions and its full tool list (names, titles, descriptions, annotations and input schemas), and never calls a tool. It follows pagination up to 500 tools; if a server lists more, the verdict says so. The probe uses a generic client name. It goes through a guarded fetch with these protections:
- https only
- no redirects
- private, loopback, link-local, CGNAT, benchmark, multicast and other reserved addresses are refused, for IPv4 and IPv6, including IPv4 addresses embedded in IPv6 (mapped, compatible, NAT64, 6to4, Teredo), whether given as IP literals or reached by DNS
- the address check runs inside the connection's own DNS lookup, so DNS rebinding can't get around it

## Known limits

- The static rules are pattern-based. A determined attacker can get past them, which is why there's a separate model review and a human approval step.
- A download and its execution are caught on one line (or one backslash-continued line), not across separate lines. Payloads hidden in variation selectors are flagged but not decoded.
- Only direct npm dependencies (including optional and non-optional peer ones) are checked, for install scripts and OSV advisories, up to 60 per package. Dependencies that point at a git repository, URL or path are flagged rather than fetched. Python direct dependencies are only checked by name against OSV malware listings; their versions, code and other advisories aren't. Platform-specific wheels and container images aren't scanned. An npm tarball is checked against the hash the registry publishes for that version (sha512, or sha1 on old packages that list nothing else); if it does not match, or the registry lists no usable hash, the vet fails with that reason and gives no verdict. That shows the tarball is the one the registry describes. The registry's signatures and provenance attestations themselves are not verified.
- Remote MCP servers must use https; an entry with a plain-http URL gets no install plan. Header values for remote servers come from variables named `MCP_<SERVER>_<HEADER>`.
- Remote MCP servers can change at any time. `check_updates` re-probes them and compares the server instructions and full tool definitions, but between checks you're trusting the operator. A server could also show the probe something different from what it shows your agent.
- A plugin file counts as run by a hook or server when its path appears in the command or in a script that command runs, including by bare name from a folder the command `cd`s into, a server's `cwd`, or the script's own folder. Paths built at run time (variables, `$(...)`, globs) are not followed, so such a script can still be treated as documentation.
- Plugin `dependencies` on other plugins aren't followed. A remote MCP server bundled in a plugin is only reported, not vetted.
- Plugins are Claude Code only. For Codex and Cursor, `recommend` leaves them out.
- On Windows, skillscout looks for `claude.exe` or an npm-installed `claude.cmd` on `PATH` (never in the current directory). It never runs the `.cmd` or a shell: it runs the program the launcher wraps. If it can't work out what that is, it says so, user-scope MCP installs edit the config file directly and plugin installs fail; the native installer avoids this. This path has not yet been tested on a Windows machine.
- Project-scope plugin installs pin to a copy in *your* home directory. Teammates need to install the plugin themselves.

## Development

```bash
npm test          # unit tests (no network)
npm run typecheck
npm run dev       # run the server from source
npm run eval      # detection accuracy (downloads datasets; static rules only unless --llm)
```

Releasing: `npm run release <version>` bumps every version (package, MCP Registry entry, plugin and marketplace), runs the checks, then commits and tags locally. Pushing the tag starts the `release` workflow. Once approved, it publishes to npm (trusted publishing, with provenance) and then to the MCP Registry, with no stored tokens.
