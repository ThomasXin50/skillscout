import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { isPrivate, safeFetch } from "./safeFetch.js";

export interface ProbedTool {
  name: string;
  description: string;
  inputSchema: unknown;
}

export type ProbeResult =
  | { status: "ok"; tools: ProbedTool[] }
  | { status: "auth_required" | "unreachable" | "refused_target"; reason: string };

/**
 * Connect to a remote MCP server and list its tools, without calling any.
 * Tool descriptions are where "tool poisoning" lives, so this is the one
 * thing worth inspecting on a server whose code we cannot see.
 */
export async function probeRemote(url: string, transport: string, timeoutMs = 15000): Promise<ProbeResult> {
  const target = checkTarget(url);
  if (target) return { status: "refused_target", reason: target };

  const client = new Client({ name: "skillscout-probe", version: "0.1.0" });
  const t =
    transport === "sse"
      ? new SSEClientTransport(new URL(url), { fetch: safeFetch })
      : new StreamableHTTPClientTransport(new URL(url), { fetch: safeFetch });
  const timer = new Promise<never>((_, rej) => setTimeout(() => rej(new Error("timed out")), timeoutMs));
  try {
    await Promise.race([client.connect(t), timer]);
    const res = await Promise.race([client.listTools(), timer]);
    return {
      status: "ok",
      tools: res.tools.slice(0, 200).map((x) => ({
        name: String(x.name),
        description: String(x.description ?? ""),
        inputSchema: x.inputSchema,
      })),
    };
  } catch (e) {
    const msg = [(e as Error).message, ((e as Error).cause as Error | undefined)?.message].filter(Boolean).join(": ");
    if (/private address/i.test(msg)) return { status: "refused_target", reason: "Server resolves to a private/loopback address" };
    if (/401|403|unauthori[sz]ed|forbidden|auth/i.test(msg)) return { status: "auth_required", reason: "Server requires authentication; tools could not be listed." };
    return { status: "unreachable", reason: msg.slice(0, 200) };
  } finally {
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

export { isPrivate };
