/**
 * What kind of file a path names, judged by its extension or name alone.
 *
 * The scanner, the verdict and the vetters all ask these questions. Where they draw the
 * line differently, the difference is an argument here, so it can be seen in one place
 * and is not a second regex somewhere else.
 */

const DOC = /\.(md|mdx|markdown|txt)$/i;
const MDC = /\.mdc$/i;
const RST = /\.rst$/i;

/**
 * Documentation by extension: md, mdx, markdown, txt.
 *
 * Two more extensions count only where the caller says so:
 *  - `mdc` (Cursor rules) for the scanner, which grades it as markdown. Not for capping
 *    findings in plugins and packages or for the verdict: there a .mdc file is instructions, not docs.
 *  - `rst` for the order files go to the model review.
 */
export function isDocFile(path: string, also: { mdc?: boolean; rst?: boolean } = {}): boolean {
  return DOC.test(path) || (!!also.mdc && MDC.test(path)) || (!!also.rst && RST.test(path));
}

const CODE = {
  /** Skills (vet_skill and audit). */
  skill: /\.(sh|bash|zsh|fish|py|js|mjs|cjs|ts|rb|pl|php|ps1|bat|cmd|go|rs|lua)$/i,
  /** Plugins: the skill list without fish, go, rs and lua. */
  plugin: /\.(sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|php|ps1|bat|cmd)$/i,
  /** MCP packages: JavaScript, TypeScript and Python source only. */
  package: /\.(m?[jt]s|cjs|py)$/i,
  /** Ordering files for the model review: the skill list plus jsx/tsx and the c/m module variants. */
  review: /\.(sh|bash|zsh|fish|py|[cm]?[jt]sx?|rb|pl|php|ps1|bat|cmd|go|rs|lua)$/i,
};

/** Code by extension. Which extensions count depends on who asks; each list is as its caller had it. */
export function isCodeFile(path: string, list: keyof typeof CODE): boolean {
  return CODE[list].test(path);
}

/** A SKILL.md at any depth. */
export function isSkillMd(path: string): boolean {
  return /(^|\/)SKILL\.md$/.test(path);
}
