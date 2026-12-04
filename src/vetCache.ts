import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { cacheDir } from "./paths.js";
import { VERSION } from "./version.js";
import type { VetResult } from "./types.js";

/**
 * The key includes skillscout's own version: a verdict is only as good as the
 * rules that produced it, so results from another release are never found,
 * neither by a later vet nor by an install.
 */
export function vetKey(kind: string, id: string, pin: string, version: string = VERSION): string {
  return createHash("sha256").update(`${version}\0${kind}\0${id}\0${pin}`).digest("hex").slice(0, 32);
}

function keyPath(kind: string, id: string, pin: string): string {
  return join(cacheDir(), "vet", `${vetKey(kind, id, pin)}.json`);
}

/**
 * Exact lookup, used by installs to find the vet the user just approved.
 * It applies no freshness policy: see loadReusableVet for that.
 */
export async function loadVet(kind: string, id: string, pin: string): Promise<VetResult | undefined> {
  try {
    return JSON.parse(await readFile(keyPath(kind, id, pin), "utf8")) as VetResult;
  } catch {
    return undefined;
  }
}

/**
 * Whether llmReview would attempt a model call right now. Mirrors the checks at
 * the top of llmReview in scan/llm.ts (the off switch, then SDK credentials).
 */
export function modelReviewPossible(env: NodeJS.ProcessEnv = process.env): boolean {
  if (env.SKILLSCOUT_LLM_REVIEW === "off") return false;
  return !!(env.ANTHROPIC_API_KEY?.trim() || env.ANTHROPIC_AUTH_TOKEN?.trim());
}

/**
 * Whether a cached vet may answer a new vet request without redoing the work.
 * A result made without a model review (no key at the time, or the call failed)
 * is not replayed once a review is possible. "refused" is kept: the model did
 * run, and a refusal already forces at least "review".
 */
export function isReusable(v: VetResult, env: NodeJS.ProcessEnv = process.env): boolean {
  const status = v.llm?.status;
  if (status === "ok" || status === "refused") return true;
  return !modelReviewPossible(env);
}

/** Cache lookup for the vetters: loadVet plus the isReusable policy. */
export async function loadReusableVet(kind: string, id: string, pin: string): Promise<VetResult | undefined> {
  const v = await loadVet(kind, id, pin);
  return v && isReusable(v) ? v : undefined;
}

/** `id` defaults to the result's own id, which is where installs look. vetMcp also files each package result under an id that names the exact files. */
export async function saveVet(v: VetResult, id: string = v.id): Promise<void> {
  const p = keyPath(v.kind, id, v.sha);
  await mkdir(join(cacheDir(), "vet"), { recursive: true });
  await writeFile(p, JSON.stringify(v, null, 2));
}
