import { getJson } from "./http.js";

const BASE = process.env.MCP_REGISTRY_URL || "https://registry.modelcontextprotocol.io";

export interface McpEnvVar {
  name: string;
  description?: string;
  isSecret?: boolean;
  isRequired?: boolean;
}

export interface McpPackage {
  registryType: string; // npm | pypi | oci | nuget | mcpb
  identifier: string;
  version?: string;
  runtimeHint?: string;
  transport?: { type: string; url?: string };
  environmentVariables?: McpEnvVar[];
  packageArguments?: unknown[];
  runtimeArguments?: unknown[];
}

export interface McpRemote {
  type: string; // streamable-http | sse
  url: string;
  headers?: { name: string; description?: string; isSecret?: boolean }[];
}

export interface McpServerEntry {
  name: string;
  description?: string;
  version: string;
  websiteUrl?: string;
  repository?: { url?: string; source?: string; subfolder?: string };
  packages?: McpPackage[];
  remotes?: McpRemote[];
  status?: string;
  publishedAt?: string;
  updatedAt?: string;
}

interface Envelope {
  server: Omit<McpServerEntry, "status" | "publishedAt" | "updatedAt">;
  _meta?: Record<string, { status?: string; publishedAt?: string; updatedAt?: string; isLatest?: boolean }>;
}

function unwrap(e: Envelope): McpServerEntry & { isLatest: boolean } {
  const meta = e._meta?.["io.modelcontextprotocol.registry/official"] ?? {};
  return {
    ...e.server,
    status: meta.status,
    publishedAt: meta.publishedAt,
    updatedAt: meta.updatedAt,
    isLatest: meta.isLatest ?? true,
  };
}

export async function searchMcpRegistry(query: string, limit = 20): Promise<McpServerEntry[]> {
  const data = await getJson<{ servers: Envelope[] }>(
    `${BASE}/v0/servers?${new URLSearchParams({ search: query, limit: String(limit), version: "latest" })}`,
  );
  return (data.servers ?? []).map(unwrap).filter((s) => s.isLatest && s.status !== "deleted" && s.status !== "deprecated");
}

/** Fetch one server by registry name, at a specific version or the latest. */
export async function getMcpServer(name: string, version?: string): Promise<McpServerEntry> {
  const enc = encodeURIComponent(name);
  const path = version
    ? `/v0/servers/${enc}/versions/${encodeURIComponent(version)}`
    : `/v0/servers/${enc}/versions/latest`;
  const data = await getJson<Envelope>(`${BASE}${path}`);
  return unwrap(data);
}
