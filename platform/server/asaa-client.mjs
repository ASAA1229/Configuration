// Versioned read-only client for ASAA's employee/department API (CFG-22). GET requests only, base URL plus a service
// token from the environment. It never touches the ASAA database. Disabled (NOT_YET_AVAILABLE) when not configured.

import { ApiError, notYetAvailable } from "./errors.mjs";

export const ASAA_API_VERSION = "v1";

export function createAsaaClient({ baseUrl, serviceToken }, fetchImpl = fetch) {
  const configured = Boolean(baseUrl && serviceToken);
  const root = configured ? `${baseUrl.replace(/\/$/, "")}/api/${ASAA_API_VERSION}` : "";

  async function get(path) {
    if (!configured) throw notYetAvailable("ASAA integration (ASAA_API_BASE_URL / ASAA_SERVICE_TOKEN)");
    let res;
    try {
      res = await fetchImpl(`${root}${path}`, { method: "GET", headers: { accept: "application/json", authorization: `Bearer ${serviceToken}` }, signal: AbortSignal.timeout(10_000) });
    } catch {
      throw new ApiError(502, "ASAA_UNREACHABLE", "ASAA API could not be reached");
    }
    if (!res.ok) throw new ApiError(502, "ASAA_ERROR", `ASAA API returned HTTP ${res.status}`);
    const body = await res.json();
    return Array.isArray(body) ? body : (body.items ?? body.data ?? []);
  }

  return {
    configured,
    apiVersion: ASAA_API_VERSION,
    listEmployees: () => get("/employees"),
    listDepartments: () => get("/departments"),
  };
}
