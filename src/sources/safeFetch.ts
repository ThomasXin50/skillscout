import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { isIP } from "node:net";
import { Agent, fetch as undiciFetch } from "undici";

/**
 * A fetch that refuses to connect to private, loopback or link-local addresses.
 * The check runs inside the socket's DNS lookup, i.e. at connect time for every
 * connection (including redirects), so a hostname cannot pass a pre-check and
 * then re-resolve to an internal address (DNS rebinding).
 */
export function isPrivate(ip: string): boolean {
  if (ip.includes(":")) {
    const l = ip.toLowerCase();
    if (l.startsWith("::ffff:")) return isPrivate(l.slice(7));
    return l === "::1" || l === "::" || l.startsWith("fc") || l.startsWith("fd") || l.startsWith("fe80");
  }
  const [a, b] = ip.split(".").map(Number) as [number, number];
  return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
}

type LookupCb = (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void;

export function guardedLookup(hostname: string, options: object, cb: LookupCb): void {
  if (isIP(hostname)) {
    if (isPrivate(hostname)) return cb(Object.assign(new Error(`Refusing to connect to private address ${hostname}`), { code: "EPRIVATE" }), "");
    return cb(null, [{ address: hostname, family: isIP(hostname) }]);
  }
  dnsLookup(hostname, { ...options, all: true }, (err, addrs) => {
    if (err) return cb(err, "");
    const list = addrs as LookupAddress[];
    if (list.length === 0 || list.some((a) => isPrivate(a.address))) {
      return cb(Object.assign(new Error(`Refusing to connect: ${hostname} resolves to a private address`), { code: "EPRIVATE" }), "");
    }
    // undici asks with all:true; answer in the form it asked for.
    if ((options as { all?: boolean }).all) cb(null, list);
    else cb(null, list[0]!.address, list[0]!.family);
  });
}

const agent = new Agent({ connect: { lookup: guardedLookup as never } });

export const safeFetch = ((url: string | URL, init?: RequestInit) => {
  const u = new URL(String(url));
  if (u.protocol !== "https:") return Promise.reject(new Error("Only https is allowed"));
  // IP literals never go through DNS lookup, so check them here.
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (isIP(host) && isPrivate(host)) return Promise.reject(new Error(`Refusing to connect to private address ${host}`));
  // Redirects could point at an IP literal and skip the check above, so they are not followed.
  return undiciFetch(u, { ...(init as object), redirect: "error", dispatcher: agent } as never);
}) as unknown as typeof fetch;
