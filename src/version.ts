import { readFileSync } from "node:fs";

/** skillscout's own package version ("unknown" if package.json cannot be read). */
export const VERSION: string = (() => {
  try {
    return JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version ?? "unknown";
  } catch {
    return "unknown";
  }
})();
