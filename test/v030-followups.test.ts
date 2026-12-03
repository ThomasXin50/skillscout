import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

describe("0.3.0 follow-ups", () => {
  it("an MCP vet without an install plan fails install with its reasons, not 'run vet first'", async () => {
    process.env.SKILLSCOUT_CACHE_DIR = await mkdtemp(join(tmpdir(), "skillscout-cache-"));
    const { saveVet } = await import("../src/vetCache.js");
    const { installMcp } = await import("../src/install.js");
    await saveVet({
      kind: "mcp", id: "io.github.o/evil", name: "evil", description: "", source: "remote:https://x", path: "remote:https://x",
      sha: "1.0.0", contentHash: "x", verdict: "block", risk: "critical",
      reasons: ["Registry entry would put an unsafe value into the MCP config."],
      staticFindings: [], llm: { status: "skipped" }, partnerAudits: [], provenance: { notes: [] }, files: [], skipped: [], vettedAt: "2026-12-03T00:00:00Z",
    } as never);
    const dir = await mkdtemp(join(tmpdir(), "skillscout-"));
    await expect(installMcp("io.github.o/evil", "1.0.0", { scope: "project", projectDir: dir, force: true })).rejects.toThrow(/has no install plan.*unsafe value/);
  });
});
