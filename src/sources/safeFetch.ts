import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { BlockList, isIP } from "node:net";
import { Agent, fetch as undiciFetch } from "undici";

const V4_BLOCKED: [string, number][] = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15],
  ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
];
const V6_BLOCKED: [string, number][] = [
  ["::", 96], // unspecified, loopback and IPv4-compatible
  ["64:ff9b:1::", 48], ["100::", 64], ["2001::", 32], ["2001:db8::", 32], ["2002::", 16], // local NAT64, discard, Teredo, documentation, 6to4
  ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8],
];
const blocked = new BlockList();
for (const [net, bits] of V4_BLOCKED) {
  blocked.addSubnet(net, bits, "ipv4"); // BlockList also applies ipv4 rules to IPv4-mapped (::ffff:a.b.c.d) addresses
  blocked.addSubnet(`64:ff9b::${net}`, 96 + bits, "ipv6"); // the same range reached through NAT64
}
for (const [net, bits] of V6_BLOCKED) blocked.addSubnet(net, bits, "ipv6");

/** True for anything that is not a public unicast address, and for anything that is not an IP at all. */
export function isPrivate(ip: string): boolean {
  const family = isIP(ip);
  return family === 0 || blocked.check(ip, family === 6 ? "ipv6" : "ipv4");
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

/**
 * A fetch that refuses to connect to private, loopback or link-local addresses.
 * The check runs inside the socket's DNS lookup, i.e. at connect time for every
 * connection (including redirects), so a hostname cannot pass a pre-check and
 * then re-resolve to an internal address (DNS rebinding).
 */
export const safeFetch = ((url: string | URL, init?: RequestInit) => {
  const u = new URL(String(url));
  if (u.protocol !== "https:") return Promise.reject(new Error("Only https is allowed"));
  // IP literals never go through DNS lookup, so check them here.
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (isIP(host) && isPrivate(host)) return Promise.reject(new Error(`Refusing to connect to private address ${host}`));
  // Redirects could point at an IP literal and skip the check above, so they are not followed.
  return undiciFetch(u, { ...(init as object), redirect: "error", dispatcher: agent } as never);
}) as unknown as typeof fetch;
