// Generates platform/contracts/openapi.v1.json from the route table. `npm run openapi` rewrites the file;
// the test suite fails if the committed file differs from this output.

import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { routes } from "../routes.mjs";

export const CONTRACT_PATH = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "contracts", "openapi.v1.json");

const QUERY = {
  "/admin/employees": ["status", "departmentId", "q", "limit", "offset"],
  "/admin/devices": ["status", "employeeId", "q", "limit", "offset"],
  "/admin/events": ["deviceId", "severity", "type", "limit", "offset"],
  "/admin/audit": ["actor", "action", "actionPrefix", "targetType", "targetId", "from", "to", "limit", "offset"],
  "/admin/assignments": ["employeeId"],
  "/admin/packages": ["applicationId", "status"],
  "/admin/policy-assignments": ["policyName"],
  "/admin/policies/{name}/diff": ["from", "to"],
  "/portal/catalog": ["deviceId"],
};
const SUCCESS = { POST: "201", DELETE: "204" };
const errRef = (description) => ({ description, content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } });

export function buildOpenApi() {
  const paths = {};
  for (const r of routes) {
    const op = {
      tags: [r.tag],
      summary: r.summary,
      operationId: `${r.method.toLowerCase()}_${r.path.replace(/[{}]/g, "").replace(/[^A-Za-z0-9]+/g, "_").replace(/^_|_$/g, "")}`,
      parameters: [
        ...[...r.path.matchAll(/\{(\w+)\}/g)].map((m) => ({ name: m[1], in: "path", required: true, schema: { type: "string" } })),
        ...(QUERY[r.path] && r.method === "GET" ? QUERY[r.path].map((name) => ({ name, in: "query", required: false, schema: { type: ["limit", "offset"].includes(name) ? "integer" : "string" } })) : []),
      ],
      responses: {},
    };
    if (!op.parameters.length) delete op.parameters;
    if (r.auth === "user") { op.security = [{ bearerAuth: [] }]; op["x-roles"] = r.roles; }
    else if (r.auth === "device") op.security = [{ deviceSignature: [] }];
    else if (r.auth === "device-any") { op.security = [{ deviceSignature: [] }]; op["x-trust"] = "any device status"; }
    else op.security = [];
    if (r.req) op.requestBody = { required: true, content: { "application/json": { schema: r.req } } };
    if (r.binaryRequest) op.requestBody = { required: true, content: { "application/octet-stream": { schema: { type: "string", format: "binary" } } } };
    const ok = r.path.endsWith("/download") ? "200" : r.path === "/agent/events" || r.path === "/agent/install-status" ? "202" : r.path === "/agent/enroll" ? "201" : r.method === "POST" && /\/(approve|reject|revoke|suspend|activate|deactivate|rollout|rollback)$/.test(r.path) && !r.path.endsWith("/rollback") ? "200" : SUCCESS[r.method] ?? "200";
    op.responses[ok] = r.binary
      ? { description: "Artifact bytes", headers: { "X-Package-Sha256": { schema: { type: "string" } }, "X-Package-Signature": { schema: { type: "string" } }, "X-Package-Manifest": { schema: { type: "string" } } }, content: { "application/octet-stream": { schema: { type: "string", format: "binary" } } } }
      : ok === "204" ? { description: "No content" } : { description: "Success", content: { "application/json": { schema: { type: "object" } } } };
    if (r.path === "/agent/update") op.responses["204"] = { description: "No update is offered to this device" };
    op.responses["400"] = errRef("Validation error");
    if (r.auth !== "public") { op.responses["401"] = errRef("Unauthenticated or invalid signature"); op.responses["403"] = errRef("Forbidden (role, trust or ownership)"); }
    op.responses["404"] = errRef("Not found");
    (paths[r.path] ??= {})[r.method.toLowerCase()] = op;
  }
  return {
    openapi: "3.0.3",
    info: {
      title: "ASAA Configuration Platform API",
      version: "1.0.0",
      description: "Central backend for endpoint management, authentication, software distribution and security enforcement. User auth is a Keycloak bearer JWT (realm asaa; clients config-admin and config-portal; roles config-admin, config-helpdesk, employee). Device auth is separate: a device is trusted only when enrolled, approved and signing requests with its device key. Signed request headers: X-Device-Id, X-Timestamp (ISO-8601), X-Nonce, X-Signature = base64 ECDSA-P256-SHA256 over METHOD\nPATH\nTIMESTAMP\nNONCE\nhex(sha256(body)) where PATH is the URL path without query string; 5-minute window; nonces are single use.",
    },
    servers: [{ url: "/api/v1" }],
    tags: [...new Set(routes.map((r) => r.tag))].map((name) => ({ name })),
    paths,
    components: {
      securitySchemes: {
        bearerAuth: { type: "http", scheme: "bearer", bearerFormat: "JWT", description: "Keycloak access token (RS256, realm asaa)" },
        deviceSignature: { type: "apiKey", in: "header", name: "X-Signature", description: "Device-signed request; also requires X-Device-Id, X-Timestamp and X-Nonce headers" },
      },
      schemas: {
        Error: { type: "object", required: ["error"], properties: { error: { type: "object", required: ["code", "message", "requestId"], properties: { code: { type: "string" }, message: { type: "string" }, requestId: { type: "string" }, details: {} } } } },
      },
    },
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  writeFileSync(CONTRACT_PATH, JSON.stringify(buildOpenApi(), null, 2) + "\n");
  console.log(`wrote ${CONTRACT_PATH}`);
}
