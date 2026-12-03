import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { safeFetch } from "./safeFetch.js";

/** A tool exactly as the server listed it: title, annotations and schemas included. */
export type ProbedTool = { name: string } & Record<string, unknown>;

export type ProbeResult =
  | { status: "ok"; tools: ProbedTool[]; instructions: string; truncated: boolean }
  | { status: "auth_required" | "unreachable" | "refused_target"; reason: string };

const MAX_TOOLS = 500;
const MAX_PAGES = 20;

/**
 * Connect to a remote MCP server and read what it would put in an agent's
 * context: its instructions and its tool list, without calling any tool.
 * That text is where "tool poisoning" lives, so it is the one thing worth
 * inspecting on a server whose code we cannot see.
 */
export async function probeRemote(url: string, transport: string, timeoutMs = 15000): Promise<ProbeResult> {
  const target = checkTarget(url);
  if (target) return { status: "refused_target", reason: target };
  return probe(
    transport === "sse"
      ? new SSEClientTransport(new URL(url), { fetch: safeFetch })
      : new StreamableHTTPClientTransport(new URL(url), { fetch: safeFetch }),
    timeoutMs,
  );
}

export async function probe(t: Transport, timeoutMs = 15000): Promise<ProbeResult> {
  // A neutral identity, so a server cannot easily serve the probe something other than what it serves agents.
  const client = new Client({ name: "mcp-client", version: "1.0.0" });
  let handle: NodeJS.Timeout | undefined;
  const timer = new Promise<never>((_, rej) => (handle = setTimeout(() => rej(new Error("timed out")), timeoutMs)));
  try {
    await Promise.race([client.connect(t), timer]);
    const tools: ProbedTool[] = [];
    let cursor: string | undefined;
    let pages = 0;
    do {
      const res = await Promise.race([client.listTools(cursor ? { cursor } : undefined), timer]);
      tools.push(...res.tools);
      cursor = res.nextCursor;
    } while (cursor && ++pages < MAX_PAGES && tools.length < MAX_TOOLS);
    return {
      status: "ok",
      tools: tools.slice(0, MAX_TOOLS),
      instructions: client.getInstructions() ?? "",
      truncated: !!cursor || tools.length > MAX_TOOLS,
    };
  } catch (e) {
    const msg = [(e as Error).message, ((e as Error).cause as Error | undefined)?.message].filter(Boolean).join(": ");
    if (/private address/i.test(msg)) return { status: "refused_target", reason: "Server resolves to a private/loopback address" };
    if (/401|403|unauthori[sz]ed|forbidden|auth/i.test(msg)) return { status: "auth_required", reason: "Server requires authentication; tools could not be listed." };
    return { status: "unreachable", reason: msg.slice(0, 200) };
  } finally {
    clearTimeout(handle);
    await client.close().catch(() => {});
  }
}

/** Cheap early rejection with a clear message; the real enforcement is safeFetch at connect time. */
function checkTarget(raw: string): string | undefined {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return "Invalid URL";
  }
  if (u.protocol !== "https:") return "Only https remote servers are probed";
  if (/^(localhost|.*\.local|.*\.internal)$/i.test(u.hostname)) return "Refusing to probe a local hostname";
  return undefined;
}
