// Sends one signed message to the configured webhook address. HTTPS only, public addresses only, no redirects.
// The name is resolved here, every answer is checked, and the connection uses exactly the address that was checked, so a
// name that changes between the check and the connection (DNS rebinding) cannot reach an internal service.
// Errors are short codes. They never contain the address, the secret or anything the receiver answered.

import { createHmac } from "node:crypto";
import { lookup as dnsLookup } from "node:dns";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP } from "node:net";

export const MIN_SECRET_LENGTH = 32;
const TIMEOUT_MS = 10_000;

const blocked = new BlockList();
for (const [net, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]]) blocked.addSubnet(net, bits, "ipv4");
// Of IPv6 only global unicast (2000::/3) is allowed. Inside it: protocol assignments and Teredo, documentation, 6to4.
const globalV6 = new BlockList();
globalV6.addSubnet("2000::", 3, "ipv6");
for (const [net, bits] of [["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20]]) blocked.addSubnet(net, bits, "ipv6");

// True only for an address on the public internet. Loopback, private, link-local (cloud metadata), carrier-grade NAT,
// multicast, reserved and every IPv4 address written as IPv6 are refused.
export function isPublicAddress(address) {
  const family = isIP(address);
  if (family === 4) return !blocked.check(address, "ipv4");
  return family === 6 && globalV6.check(address, "ipv6") && !blocked.check(address, "ipv6");
}

// Reads the settings once. Returns { state: "off" | "misconfigured" | "on", problem, url, host }; problem names a setting, never a value.
export function readWebhookSettings({ url, secret, send, kinds }) {
  const bad = (problem) => ({ state: "misconfigured", problem, url: null, host: null });
  if (!url) return { state: "off", problem: null, url: null, host: null };
  let u;
  try { u = new URL(url); } catch { return bad("ALERT_WEBHOOK_URL is not a valid address"); }
  if (u.protocol !== "https:") return bad("ALERT_WEBHOOK_URL must start with https://");
  if (u.username || u.password) return bad("ALERT_WEBHOOK_URL must not contain a user name or password");
  const literal = u.hostname.replace(/^\[|\]$/g, "");
  if (isIP(literal) && !isPublicAddress(literal)) return bad("ALERT_WEBHOOK_URL must be a public address");
  if (String(secret ?? "").length < MIN_SECRET_LENGTH) return bad(`ALERT_WEBHOOK_SECRET must have at least ${MIN_SECRET_LENGTH} characters`);
  if (!send.length || send.some((k) => !kinds.includes(k))) return bad(`ALERT_WEBHOOK_SEND may contain only ${kinds.join(", ")}`);
  return { state: "on", problem: null, url: u, host: u.hostname };
}

// The receiver computes the same value over "<timestamp>.<body>" and refuses an old timestamp.
export const signWebhook = (secret, timestamp, body) => `v1=${createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex")}`;

class SendError extends Error { constructor(code) { super(code); this.code = code; } }

// deps replace the network in tests: request (as https.request), lookup (as dns.lookup), isAllowed(address).
export function createWebhookClient({ url, secret, now = () => new Date(), timeoutMs = TIMEOUT_MS }, { request = httpsRequest, lookup = dnsLookup, isAllowed = isPublicAddress } = {}) {
  const checkedLookup = (hostname, options, callback) => lookup(hostname, { all: true, verbatim: true }, (err, addresses) => {
    if (err || !addresses?.length) return callback(new SendError("name_not_found"));
    if (!addresses.every((a) => isAllowed(a.address))) return callback(new SendError("address_not_allowed"));
    return options?.all ? callback(null, addresses) : callback(null, addresses[0].address, addresses[0].family);
  });

  // Resolves when the receiver answered 2xx, otherwise rejects with an error that has a short code.
  return function send({ id, kind, body }) {
    const timestamp = String(Math.floor(now().getTime() / 1000));
    const literal = url.hostname.replace(/^\[|\]$/g, "");
    return new Promise((resolve, reject) => {
      if (isIP(literal) && !isAllowed(literal)) return reject(new SendError("address_not_allowed"));
      const fail = (err) => reject(err instanceof SendError ? err : new SendError(/^[A-Z][A-Z0-9_]{2,60}$/.test(err?.code ?? "") ? err.code.toLowerCase() : "connection_failed"));
      const req = request(url, {
        method: "POST", agent: false, lookup: checkedLookup, rejectUnauthorized: true, signal: AbortSignal.timeout(timeoutMs),
        headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body), "user-agent": "asaa-configuration-webhook/1", "x-asaa-delivery": id, "x-asaa-event": kind, "x-asaa-timestamp": timestamp, "x-asaa-signature": signWebhook(secret, timestamp, body) },
      }, (res) => {
        const status = res.statusCode ?? 0;
        res.destroy(); // the answer's content is never read
        if (status >= 200 && status < 300) resolve(status);
        else reject(new SendError(status >= 300 && status < 400 ? "redirect_refused" : `http_${status}`));
      });
      req.on("error", (err) => fail(err?.name === "TimeoutError" || err?.cause?.name === "TimeoutError" || err?.name === "AbortError" ? new SendError("timeout") : err));
      req.end(body);
      return undefined;
    });
  };
}
