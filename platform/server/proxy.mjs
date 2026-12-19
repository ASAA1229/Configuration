// Client address behind a reverse proxy. X-Forwarded-For is believed only when the TCP peer is a trusted proxy
// (TRUSTED_PROXIES: IPs or CIDR ranges, IPv4 or IPv6). The header is then read from the right, skipping trusted hops,
// so a client cannot pick its own address by sending a forged X-Forwarded-For through the proxy.

import { BlockList, isIP } from "node:net";

const unmap = (ip) => {
  const s = String(ip ?? "").trim().replace(/^\[|\]$/g, "");
  return /^::ffff:\d{1,3}(\.\d{1,3}){3}$/i.test(s) ? s.slice(7) : s;
};

export function createProxyTrust(entries = []) {
  const list = new BlockList();
  let count = 0;
  for (const raw of entries) {
    const [addr, bits] = String(raw).trim().split("/");
    const ip = unmap(addr);
    const family = isIP(ip);
    if (!family) throw new Error(`TRUSTED_PROXIES entry is not an IP address or CIDR range: ${raw}`);
    const type = family === 6 ? "ipv6" : "ipv4";
    if (bits === undefined) list.addAddress(ip, type);
    else {
      const prefix = Number(bits);
      if (!Number.isInteger(prefix) || prefix < 0 || prefix > (family === 6 ? 128 : 32)) throw new Error(`TRUSTED_PROXIES entry has an invalid prefix: ${raw}`);
      list.addSubnet(ip, prefix, type);
    }
    count++;
  }
  const trusted = (ip) => {
    const a = unmap(ip);
    const family = isIP(a);
    return count > 0 && family !== 0 && list.check(a, family === 6 ? "ipv6" : "ipv4");
  };
  return {
    trusted,
    clientIp(req) {
      const peer = unmap(req.socket?.remoteAddress) || null;
      if (!peer || !trusted(peer)) return peer;
      const header = req.headers?.["x-forwarded-for"];
      const hops = (Array.isArray(header) ? header.join(",") : String(header ?? "")).split(",").map(unmap).filter(Boolean);
      for (let i = hops.length - 1; i >= 0; i--) {
        if (!isIP(hops[i])) return peer;
        if (!trusted(hops[i])) return hops[i];
      }
      return hops[0] ?? peer;
    },
  };
}
