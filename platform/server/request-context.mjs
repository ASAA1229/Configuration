// Per-request correlation context (ASAA ecosystem registry: contracts.correlationHeader "X-Request-ID").
// A valid incoming X-Request-ID is reused, anything else is replaced by a new UUID. Outbound calls to other ecosystem
// services (asaa-client.mjs) read the current id from here and forward it.

import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";

export const REQUEST_ID_HEADER = "x-request-id";
export const REQUEST_ID_PATTERN = /^[A-Za-z0-9._-]{8,64}$/;

const storage = new AsyncLocalStorage();

export function resolveRequestId(header) {
  return typeof header === "string" && REQUEST_ID_PATTERN.test(header) ? header : randomUUID();
}

export function runWithRequestId(requestId, fn) {
  return storage.run({ requestId }, fn);
}

export function currentRequestId() {
  return storage.getStore()?.requestId;
}
