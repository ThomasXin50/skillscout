import { VERSION } from "../version.js";

const UA = `skillscout/${VERSION}`;

export class HttpError extends Error {
  constructor(
    public status: number,
    public url: string,
    message: string,
  ) {
    super(message);
  }
}

export async function getJson<T>(url: string, init: RequestInit = {}, timeoutMs = 15000): Promise<T> {
  const res = await fetchWithTimeout(url, init, timeoutMs);
  if (!res.ok) throw new HttpError(res.status, url, `GET ${redact(url)} -> HTTP ${res.status}`);
  return (await res.json()) as T;
}

export async function getBytes(url: string, init: RequestInit = {}, maxBytes = 2_000_000, timeoutMs = 20000): Promise<Buffer> {
  const res = await fetchWithTimeout(url, init, timeoutMs);
  if (!res.ok) throw new HttpError(res.status, url, `GET ${redact(url)} -> HTTP ${res.status}`);
  const len = Number(res.headers.get("content-length") ?? "0");
  if (len > maxBytes) throw new Error(`Response too large (${len} bytes) from ${redact(url)}`);
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > maxBytes) throw new Error(`Response too large (${buf.length} bytes) from ${redact(url)}`);
  return buf;
}

async function fetchWithTimeout(url: string, init: RequestInit, timeoutMs: number): Promise<Response> {
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...init,
      redirect: "follow",
      signal: controller.signal,
      headers: { "user-agent": UA, ...(init.headers as Record<string, string> | undefined) },
    });
  } finally {
    clearTimeout(t);
  }
}

function redact(url: string): string {
  return url.replace(/([?&](?:token|key|access_token)=)[^&]+/gi, "$1***");
}
