import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { cacheDir } from "./paths.js";
import type { VetResult } from "./types.js";

function keyPath(kind: string, id: string, pin: string): string {
  const h = createHash("sha256").update(`${kind}\0${id}\0${pin}`).digest("hex").slice(0, 32);
  return join(cacheDir(), "vet", `${h}.json`);
}

export async function loadVet(kind: string, id: string, pin: string): Promise<VetResult | undefined> {
  try {
    return JSON.parse(await readFile(keyPath(kind, id, pin), "utf8")) as VetResult;
  } catch {
    return undefined;
  }
}

export async function saveVet(v: VetResult): Promise<void> {
  const p = keyPath(v.kind, v.id, v.sha);
  await mkdir(join(cacheDir(), "vet"), { recursive: true });
  await writeFile(p, JSON.stringify(v, null, 2));
}
