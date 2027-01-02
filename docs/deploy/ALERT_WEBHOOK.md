# Alerts and audit feed to another system

The server can send alerts, device events and audit entries to one address, for example the HTTPS collector of a SIEM. It is off until you set it up. It has been tested with a local receiver only, not with a real SIEM product.

## Turn it on

Set these in the server's environment (`deploy/oracle/.env` on the Oracle VM) and restart the server:

| Variable | Meaning |
|---|---|
| `ALERT_WEBHOOK_URL` | The receiver's address. It must start with `https://` and lead to the public internet. Treat it as a secret when it contains a token |
| `ALERT_WEBHOOK_SECRET` | The signing secret, at least 32 characters. Create one with `openssl rand -hex 32` and give the receiver the same value |
| `ALERT_WEBHOOK_SEND` | What to send, separated by commas: `audit`, `events`, `alerts`. Empty: all three |

Then open **Monitoring, Alerts** in the dashboard and choose **Send a test**. To turn it off, empty `ALERT_WEBHOOK_URL`.

The first start with the webhook on begins with new entries; the older audit log is not sent. If you turn it off and on again, entries from the time in between are sent then.

**Privacy:** audit entries contain account ids, IP addresses and names, and device events can contain app names. Send them only to a system that may hold this data.

## What is sent

A `POST` with JSON: `{ "version": 1, "id", "kind", "source": "asaa-configuration", "createdAt", "items": [...] }`, at most 100 items.

| `kind` | Items |
|---|---|
| `audit` | Every audit entry in order, with `hash` and `previousHash`, so the receiver can see that none is missing |
| `events` | Every event the devices report |
| `alerts` | `drift.detected`, `compliance.failed` (once per device, and again when the reasons change), `compliance.resolved` |
| `test` | The test from the dashboard |

`compliance.failed` uses the same rule as access decisions, so a device that stopped reporting is included.

## Check the signature

`X-ASAA-Signature` is `v1=` and the HMAC-SHA256, in hexadecimal, of `<X-ASAA-Timestamp>.<body>` with the secret. Refuse a message when the signature differs or the timestamp is older than five minutes. A message can arrive twice; `X-ASAA-Delivery` is then the same.

```js
const expected = "v1=" + createHmac("sha256", secret).update(`${headers["x-asaa-timestamp"]}.${rawBody}`).digest("hex");
const ok = expected.length === signature.length && timingSafeEqual(Buffer.from(expected), Buffer.from(signature));
```

## When the receiver does not answer

Every answer other than 2xx counts as a failure. The server tries again after 1, 2, 4 and up to 60 minutes, 24 times in all (about 18 hours). After that the delivery is marked as failed, Monitoring shows "Needs attention", and **Try now** sends it again. While 200 deliveries wait, no new ones are prepared; the entries stay in the audit log and follow later. Delivered messages are removed at once, their log lines after 30 days, failed ones after 90 days.

## Limits that protect the server

- Only HTTPS with a valid certificate. Redirects are refused.
- The server looks the name up itself, refuses it when any answer is a private, loopback, link-local or reserved address, and connects to exactly the address it checked.
- The address and the secret are never in the logs, in API answers or in the dashboard. Only the receiver's host name is shown, to administrators.
