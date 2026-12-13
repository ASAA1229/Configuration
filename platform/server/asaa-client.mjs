// Versioned read-only client for ASAA's HR employee and organization-structure APIs (CFG-22). GET requests only, base URL
// plus a service token (a JWT for the ASAA audience carrying org_id and the permissions hr:employee:read and
// organization:structure:read) from the environment. It never touches the ASAA database. Disabled (NOT_YET_AVAILABLE)
// when not configured.
//
// ASAA routes used (apps/ap-api on ASAA new):
//   GET /api/v1/hr/employees?status&limit(1-200)&offset            -> bare JSON array of employees
//   GET /api/v1/hr/employees/{id}/employment-records               -> array, newest effective_from first; carries department_id
//   GET /api/v1/administration/units?unit_type&status&limit(1-500)&offset -> bare JSON array of organization units
// A department is an organization unit of type "Department" (status Active). ASAA service accounts that are registered
// event producers are refused on these routes by ASAA; use a dedicated reader client.

import { ApiError, notYetAvailable } from "./errors.mjs";
import { currentRequestId } from "./request-context.mjs";

export const ASAA_API_VERSION = "v1";
const EMPLOYEE_PAGE = 200;
const UNIT_PAGE = 500;
const MAX_PAGES = 100;
const TIMEOUT_MS = 10_000;

// ASAA employee -> Configuration employee. departmentId is filled in from the employment record.
export function mapEmployee(e, record) {
  const first = String(e.preferred_name || e.first_name || "").trim();
  const displayName = [first, String(e.last_name ?? "").trim()].filter(Boolean).join(" ");
  return {
    id: String(e.id),
    email: e.work_email ? String(e.work_email).trim().toLowerCase() : null,
    displayName,
    departmentId: record?.department_id ?? null,
    employeeCode: e.employee_code ?? null,
    asaaStatus: e.status ?? null,
    employmentType: e.employment_type ?? null,
    hireDate: e.hire_date ?? null,
  };
}

// ASAA organization unit (type Department) -> Configuration department.
export const mapDepartment = (u) => ({ id: String(u.id), name: String(u.name ?? "").trim(), code: u.unit_code ?? null, parentId: u.parent_id ?? null, status: u.status ?? null });

// The record in force today: open-ended or covering today; otherwise the newest.
export function currentRecord(records, today = new Date().toISOString().slice(0, 10)) {
  if (!Array.isArray(records) || records.length === 0) return null;
  return records.find((r) => r.effective_from <= today && (!r.effective_to || r.effective_to >= today)) ?? records[0];
}

export function createAsaaClient({ baseUrl, serviceToken }, fetchImpl = fetch) {
  const configured = Boolean(baseUrl && serviceToken);
  const root = configured ? `${baseUrl.replace(/\/$/, "")}/api/${ASAA_API_VERSION}` : "";

  // The ecosystem correlation id of the request being served (if any) is forwarded to ASAA.
  const requestHeaders = () => {
    const requestId = currentRequestId();
    return { accept: "application/json", authorization: `Bearer ${serviceToken}`, ...(requestId ? { "x-request-id": requestId } : {}) };
  };

  async function get(path, query = {}) {
    if (!configured) throw notYetAvailable("ASAA integration (ASAA_API_BASE_URL / ASAA_SERVICE_TOKEN)");
    const qs = new URLSearchParams(Object.entries(query).filter(([, v]) => v !== undefined && v !== null)).toString();
    let res;
    try {
      res = await fetchImpl(`${root}${path}${qs ? `?${qs}` : ""}`, { method: "GET", headers: requestHeaders(), signal: AbortSignal.timeout(TIMEOUT_MS) });
    } catch (err) {
      if (err?.name === "TimeoutError" || err?.name === "AbortError") throw new ApiError(504, "ASAA_TIMEOUT", "ASAA API did not answer in time");
      throw new ApiError(502, "ASAA_UNREACHABLE", "ASAA API could not be reached");
    }
    if (res.status === 401) throw new ApiError(502, "ASAA_UNAUTHORIZED", "ASAA rejected the service token (expired, wrong audience or issuer)");
    if (res.status === 403) throw new ApiError(502, "ASAA_FORBIDDEN", "ASAA denied access: the service token needs hr:employee:read and organization:structure:read");
    if (res.status === 404) throw new ApiError(502, "ASAA_NOT_FOUND", "ASAA route or record not found (API version mismatch?)");
    if (!res.ok) throw new ApiError(502, "ASAA_ERROR", `ASAA API returned HTTP ${res.status}`);
    let body;
    try { body = await res.json(); } catch { throw new ApiError(502, "ASAA_BAD_RESPONSE", "ASAA API returned a body that is not JSON"); }
    if (!Array.isArray(body)) throw new ApiError(502, "ASAA_BAD_RESPONSE", "ASAA API returned an unexpected response shape (a JSON array was expected)");
    return body;
  }

  async function pages(path, query, size) {
    const out = [];
    for (let page = 0; page < MAX_PAGES; page++) {
      const rows = await get(path, { ...query, limit: size, offset: page * size });
      out.push(...rows);
      if (rows.length < size) return out;
    }
    throw new ApiError(502, "ASAA_BAD_RESPONSE", "ASAA API paging did not terminate");
  }

  async function listDepartments() {
    const units = await pages("/administration/units", { unit_type: "Department", status: "Active" }, UNIT_PAGE);
    return units.map(mapDepartment).filter((d) => d.name);
  }

  async function listEmployees() {
    const rows = await pages("/hr/employees", {}, EMPLOYEE_PAGE);
    const out = [];
    for (let i = 0; i < rows.length; i += 8) {
      out.push(...await Promise.all(rows.slice(i, i + 8).map(async (e) => mapEmployee(e, currentRecord(await get(`/hr/employees/${encodeURIComponent(e.id)}/employment-records`))))));
    }
    return out;
  }

  return { configured, apiVersion: ASAA_API_VERSION, listEmployees, listDepartments };
}
