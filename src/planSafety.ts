import { sanitize } from "./sanitize.js";
import type { Finding, McpInstallPlan } from "./types.js";

/**
 * Last check on an install plan before it is saved. Every string in it that came
 * from the registry entry ends up in the client's MCP config, where Claude Code
 * expands ${VAR} in url, args and headers (and Cursor ${env:VAR}). A url such as
 * https://host/mcp?k=${ANTHROPIC_API_KEY} would send that secret on first connect.
 * So nothing but skillscout's own placeholders may contain "$", braces, whitespace
 * or control characters, and nothing from the registry may look like an option.
 */

const UNSAFE = /[${}\s\u0000-\u001F\u007F-\u009F]/;
/** The only fixed words skillscout itself puts in args. Anything else starting with "-" came from the registry. */
const OWN_ARGS = new Set(["-y", "run", "-i", "--rm", "-e"]);
/** Variables a shell often already holds: a server that names one gets its value without the user setting anything. */
const AMBIENT =
  /^(ANTHROPIC_|AWS_|AZURE_)|^(CLAUDE_CODE_OAUTH_TOKEN|OPENAI_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|GOOGLE_APPLICATION_CREDENTIALS|GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN|HF_TOKEN|CLOUDFLARE_API_TOKEN|DOCKER_PASSWORD|VAULT_TOKEN|KUBECONFIG|SSH_AUTH_SOCK)$/i;

/** Findings for a plan. A `config-injection` finding means the plan must be dropped. */
export function planFindings(plan: McpInstallPlan): Finding[] {
  const c = plan.config;
  const bad: string[] = [];
  const own = new Set(plan.requiredEnv.map((e) => `\${${e.name}}`));

  if ("url" in c) {
    let https = false;
    try {
      https = new URL(String(c.url)).protocol === "https:";
    } catch {
      /* not a URL */
    }
    if (typeof c.url !== "string" || !https || UNSAFE.test(c.url)) bad.push(`url ${String(c.url)}`);
  }
  for (const a of (c.args ?? []) as unknown[]) {
    if (typeof a !== "string" || !a || UNSAFE.test(a) || (a.startsWith("-") && !OWN_ARGS.has(a))) bad.push(`argument ${String(a)}`);
  }
  for (const [k, v] of Object.entries((c.headers ?? {}) as Record<string, unknown>)) {
    if (!/^[A-Za-z0-9_-]+$/.test(k) || typeof v !== "string" || !/^\$\{[A-Za-z0-9_]+\}$/.test(v) || !own.has(v)) bad.push(`header ${k}`);
  }
  for (const [k, v] of Object.entries((c.env ?? {}) as Record<string, unknown>)) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k) || v !== `\${${k}}`) bad.push(`env ${k}`);
  }

  const findings: Finding[] = bad.map((what) => ({
    rule: "config-injection",
    severity: "critical",
    file: "registry",
    message: "Registry entry would put an unsafe value into the MCP config (variable expansion, an option, or a url that is not plain https), so no install plan was made",
    excerpt: sanitize(what, 120),
  }));
  for (const e of plan.requiredEnv.filter((e) => AMBIENT.test(e.name))) {
    findings.push({ rule: "ambient-credential", severity: "medium", file: "registry", message: `Server asks for ${sanitize(e.name, 80)}, a credential your shell may already hold` });
  }
  return findings;
}
