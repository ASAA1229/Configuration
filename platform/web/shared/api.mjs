// API client: bearer token, request ids, and mapping of every failure to an ApiError.
// Errors from the server are { error: { code, message, requestId } }.

export class ApiError extends Error {
  constructor({ status = 0, code = "unknown_error", message = "Something went wrong.", requestId = null, details = [] }) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.details = Array.isArray(details) ? details : [];
  }
}

export function newRequestId(c = globalThis.crypto) {
  if (c?.randomUUID) return c.randomUUID();
  return Array.from(c.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function statusCode(status) {
  if (status === 401) return "unauthenticated";
  if (status === 403) return "forbidden";
  if (status === 404) return "not_found";
  if (status === 409) return "conflict";
  if (status === 422 || status === 400) return "invalid_request";
  if (status === 429) return "rate_limited";
  if (status >= 500) return "server_error";
  return "http_error";
}

export function defaultMessage(status) {
  if (status === 401) return "Your session has expired. Please sign in again.";
  if (status === 403) return "You do not have permission to do that.";
  if (status === 404) return "That item was not found.";
  if (status === 409) return "That conflicts with the current state. Refresh and try again.";
  if (status === 429) return "Too many requests. Please wait a moment.";
  if (status >= 500) return "The server had a problem. Please try again.";
  return "The request could not be completed.";
}

// Turns a failed fetch Response into an ApiError.
export async function mapError(res, sentRequestId) {
  let body = null;
  try { body = await res.json(); } catch { /* non-JSON body */ }
  const headerId = res.headers?.get?.("x-request-id") ?? sentRequestId ?? null;
  const e = body && typeof body === "object" ? body.error : null;
  if (e && typeof e === "object" && typeof e.code === "string") {
    return new ApiError({
      status: res.status, code: e.code,
      message: typeof e.message === "string" ? e.message : defaultMessage(res.status),
      requestId: typeof e.requestId === "string" ? e.requestId : headerId, details: e.details,
    });
  }
  return new ApiError({ status: res.status, code: statusCode(res.status), message: defaultMessage(res.status), requestId: headerId });
}

// "Message (request id: abc)" for display.
export function describeError(err) {
  if (err instanceof ApiError) {
    const why = err.details.slice(0, 5).map((d) => (typeof d === "string" ? d : [d?.path, d?.message].filter(Boolean).join(": "))).filter(Boolean).join("; ");
    const text = why ? `${err.message}: ${why}` : err.message;
    return err.requestId ? `${text} (request id: ${err.requestId})` : text;
  }
  return err?.message ? String(err.message) : "Something went wrong.";
}

export function buildQuery(params) {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params ?? {})) {
    if (v === undefined || v === null || v === "") continue;
    sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

// List endpoints may return an array or { items, total }.
export function normalizeList(data) {
  if (Array.isArray(data)) return { items: data, total: data.length };
  const items = Array.isArray(data?.items) ? data.items : [];
  return { items, total: Number.isFinite(data?.total) ? data.total : items.length };
}

import { adaptRequest, adaptResponse, intercept, warm } from "./adapt.mjs";

const LOOKUP_MS = 30_000;

// contract "platform" (default): talk to the real backend through the contract adapter. "mock": the TEMPORARY / TEST DATA mock
// already speaks the view model, so nothing is adapted.
export function createApi({ baseUrl = "/api/v1", getToken, onUnauthorized, onSecondFactor, fetchImpl, crypto: c, contract = "platform" } = {}) {
  const doFetch = fetchImpl ?? ((...a) => globalThis.fetch(...a));
  const adapting = contract === "platform";
  const lookups = new Map(); // key -> { at, answer }; short lists that several pages need, such as departments
  const pending = new Map(); // GETs on their way: asking twice at the same time is one request
  let writes = 0;
  // A raw GET whose answer may be reused for a short time. Every change made here empties the store.
  function lookup(path, query, maxAgeMs = LOOKUP_MS) {
    const key = path + buildQuery(query), hit = lookups.get(key);
    if (hit && Date.now() - hit.at < maxAgeMs) return hit.answer;
    const answer = request("GET", path, { query, noAdapt: true });
    lookups.set(key, { at: Date.now(), answer });
    answer.catch(() => { if (lookups.get(key)?.answer === answer) lookups.delete(key); });
    return answer;
  }
  const ctx = {
    lookup,
    call: (m, p, o = {}) => request(m, p, { ...o, noAdapt: true }),
    get: (p, q) => request("GET", p, { query: q }),
  };

  function request(method, path, opts = {}) {
    if (method !== "GET") return send(method, path, opts).finally(() => { writes++; lookups.clear(); });
    const key = `${opts.noAdapt ? "raw" : "view"} ${path}${buildQuery(opts.query)}`;
    const running = pending.get(key);
    if (running && running.writes === writes) return running.answer;
    const entry = { writes, answer: send(method, path, opts).finally(() => { if (pending.get(key) === entry) pending.delete(key); }) };
    pending.set(key, entry);
    return entry.answer;
  }

  async function send(method, path, opts = {}) {
    let { query, body, headers: extra, raw } = opts;
    const origPath = path, origQuery = query, adapt = adapting && !opts.noAdapt;
    if (adapt && !raw) {
      const i = await intercept(method, path, query, body, ctx);
      if (i.handled) return i.value;
      ({ method, path, query, body } = adaptRequest(method, path, query, body));
    }
    if (adapt && method === "GET") warm(origPath, ctx);
    const requestId = newRequestId(c);
    const headers = { Accept: "application/json", "X-Request-Id": requestId, ...(extra ?? {}) };
    const token = getToken ? await getToken() : null;
    if (token) headers.Authorization = `Bearer ${token}`;
    let payload;
    if (body !== undefined) {
      if (raw) payload = body;
      else { headers["Content-Type"] = "application/json"; payload = JSON.stringify(body); }
    }
    let res;
    try {
      const signal = opts.timeoutMs && globalThis.AbortSignal?.timeout ? AbortSignal.timeout(opts.timeoutMs) : undefined;
      res = await doFetch(`${baseUrl}${path}${buildQuery(query)}`, { method, headers, body: payload, credentials: "omit", ...(signal ? { signal } : {}) });
    } catch (e) {
      if (e?.name === "TimeoutError") throw new ApiError({ status: 0, code: "timeout", message: "The server did not answer in time. Please try again.", requestId });
      throw new ApiError({ status: 0, code: "network_error", message: "Could not reach the server. Check your connection and try again.", requestId });
    }
    if (!res.ok) {
      const err = await mapError(res, requestId);
      // A mistyped authenticator code also answers 401, but the session is fine: do not send the person back to sign-in.
      if (res.status === 401 && onUnauthorized && !err.code.startsWith("mfa_")) onUnauthorized(err);
      // Told here as well as thrown, because a page that loads several parts shows an error per part.
      if (onSecondFactor && (err.code === "mfa_required" || err.code === "mfa_enrollment_required")) onSecondFactor(err);
      throw err;
    }
    if (res.status === 204) return null;
    let json;
    try { json = await res.json(); } catch {
      throw new ApiError({ status: res.status, code: "bad_response", message: "The server sent an unreadable response.", requestId });
    }
    return adapt ? adaptResponse(origPath, json, ctx, origQuery) : json;
  }

  return {
    request,
    // A short list for a form or filter, at most 30 seconds old.
    lookup: async (p, query) => normalizeList(await (adapting ? lookup(p, query) : request("GET", p, { query }))),
    writes: () => writes,
    clear: () => { writes++; lookups.clear(); },
    get: (p, query) => request("GET", p, { query }),
    post: (p, body) => request("POST", p, { body: body ?? {} }),
    put: (p, body) => request("PUT", p, { body: body ?? {} }),
    patch: (p, body) => request("PATCH", p, { body: body ?? {} }),
    del: (p) => request("DELETE", p),
    upload: (p, data, contentType = "application/octet-stream") => request("PUT", p, { body: data, raw: true, headers: { "Content-Type": contentType } }),
    list: async (p, query) => normalizeList(await request("GET", p, { query })),
  };
}
