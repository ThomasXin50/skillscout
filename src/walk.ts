import { readdir } from "node:fs/promises";
import { join } from "node:path";

export interface WalkEntry {
  /** Where the entry is on disk. */
  path: string;
  /** Its path from the walked directory, with "/" between parts on every platform. */
  rel: string;
  /** True for a symbolic link (to anything); false for a regular file. */
  symlink: boolean;
}

/**
 * The regular files under a directory, depth first, in the order readdir gives them.
 *
 * Symbolic links are never followed, whether they point at a file or a directory. By default
 * they are left out; with `symlinks` they are yielded too, marked, so the caller can report them.
 * No directory is skipped by name and there are no limits: callers that need a budget count as
 * they consume. Anything else (sockets, FIFOs, devices) is left out. A directory that cannot be
 * read throws.
 */
export async function* walkFiles(dir: string, opts: { symlinks?: boolean } = {}, prefix = ""): AsyncGenerator<WalkEntry> {
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, e.name);
    const rel = prefix ? `${prefix}/${e.name}` : e.name;
    if (e.isSymbolicLink()) {
      if (opts.symlinks) yield { path, rel, symlink: true };
    } else if (e.isDirectory()) yield* walkFiles(path, opts, rel);
    else if (e.isFile()) yield { path, rel, symlink: false };
  }
}
