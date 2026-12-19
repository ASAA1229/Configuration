// JSON schemas and validators for policy documents and assignments. Reuses the repository's schema validator
// (checks/lib/schema.mjs) so there is one validation approach across the project.
import { validate } from "../../checks/lib/schema.mjs";
import { REGISTRY_HIVES, REGISTRY_KINDS, validateRegistrySettings } from "./registry.mjs";

export const POLICY_TYPES = ["securityBaseline", "applicationRestrictions", "applicationAccess", "update", "complianceRules", "registrySettings"];
export const TARGET_LEVELS = ["organization", "department", "role", "employee", "device"]; // ascending specificity
export const COMPLIANCE_CHECK_IDS = ["disk-encryption", "defender-realtime", "firewall", "os-min-version", "screen-lock", "local-admin", "registry-baseline"];
export const MODES = ["audit", "enforce"];

const strArr = { type: "array", items: { type: "string", minLength: 1 }, uniqueItems: true };
const base = (type, settings) => ({
  type: "object",
  required: ["type", "name", "settings"],
  additionalProperties: false,
  properties: {
    type: { const: type },
    name: { type: "string", minLength: 1, maxLength: 200 },
    description: { type: "string" },
    mode: { enum: MODES },
    settings,
  },
});
const VERSION = { type: "string", pattern: "^\\d+(\\.\\d+){0,3}$" };

export const POLICY_SCHEMAS = {
  securityBaseline: base("securityBaseline", {
    type: "object", additionalProperties: false,
    properties: {
      diskEncryption: { type: "boolean" }, defenderRealtime: { type: "boolean" }, firewall: { type: "boolean" },
      screenLock: { type: "boolean" }, localAdminRestricted: { type: "boolean" },
      minOsVersion: VERSION, screenLockMinutes: { type: "integer", minimum: 1, maximum: 1440 },
    },
  }),
  applicationRestrictions: base("applicationRestrictions", {
    type: "object", additionalProperties: false,
    properties: { allowlist: strArr, blocklist: strArr, approvedChannels: strArr, managedOnly: { type: "boolean" } },
  }),
  applicationAccess: base("applicationAccess", {
    type: "object", additionalProperties: false,
    properties: {
      defaultAccess: { enum: ["allow", "deny"] },
      rules: {
        type: "array", "x-uniqueBy": "app",
        items: {
          type: "object", required: ["app"], additionalProperties: false,
          properties: { app: { type: "string", minLength: 1 }, deny: { type: "boolean" }, allowDepartments: strArr, allowRoles: strArr, allowEmployees: strArr, allowDevices: strArr, requireCompliantDevice: { type: "boolean" } },
        },
      },
    },
  }),
  update: base("update", {
    type: "object", additionalProperties: false,
    properties: { ring: { enum: ["pilot", "broad", "all"] }, autoUpdate: { type: "boolean" }, deferDays: { type: "integer", minimum: 0, maximum: 365 }, maintenanceWindow: { type: "string" } },
  }),
  complianceRules: base("complianceRules", {
    type: "object", additionalProperties: false,
    properties: { requiredChecks: { type: "array", items: { type: "string", minLength: 1 }, uniqueItems: true }, maxReportAgeHours: { type: "integer", minimum: 1 } },
  }),
  // Windows registry values under Group Policy roots (see registry.mjs for the lock-out safety rules).
  registrySettings: base("registrySettings", {
    type: "object", additionalProperties: false, required: ["values"],
    properties: {
      values: {
        type: "array", minItems: 1, maxItems: 200,
        items: {
          type: "object", required: ["hive", "path", "name", "type", "data"], additionalProperties: false,
          properties: { hive: { enum: REGISTRY_HIVES }, path: { type: "string", minLength: 1, maxLength: 255 }, name: { type: "string", minLength: 1, maxLength: 255 }, type: { enum: REGISTRY_KINDS }, data: { type: ["integer", "string"] } },
        },
      },
    },
  }),
};

export const ASSIGNMENT_SCHEMA = {
  type: "object",
  required: ["id", "policy", "target"],
  additionalProperties: false,
  properties: {
    id: { type: "string", minLength: 1 },
    policyId: { type: "string" },
    policyVersion: { type: "integer", minimum: 1 },
    policy: { type: "object" },
    target: { type: "object", required: ["level", "id"], additionalProperties: false, properties: { level: { enum: TARGET_LEVELS }, id: { type: "string", minLength: 1 } } },
    override: { type: "boolean" },
    reason: { type: "string" },
  },
};

/**
 * Validates a policy document against the schema for its type.
 * @param {object} policy
 * @returns {{valid: boolean, errors: Array<{path: string, message: string}>}}
 */
export function validatePolicy(policy) {
  const schema = POLICY_SCHEMAS[policy?.type];
  if (!schema) return { valid: false, errors: [{ path: "$.type", message: `type must be one of ${POLICY_TYPES.join(", ")}` }] };
  const errors = validate(schema, policy);
  if (errors.length === 0 && policy.type === "registrySettings") errors.push(...validateRegistrySettings(policy.settings));
  return { valid: errors.length === 0, errors };
}

/**
 * Validates an assignment (shape, embedded policy, and the rule that overrides are device-level with an admin reason).
 * @param {object} assignment
 * @returns {{valid: boolean, errors: Array<{path: string, message: string}>}}
 */
export function validateAssignment(assignment) {
  const errors = validate(ASSIGNMENT_SCHEMA, assignment);
  if (errors.length === 0) {
    errors.push(...validatePolicy(assignment.policy).errors.map((e) => ({ path: `$.policy${e.path.slice(1)}`, message: e.message })));
    if (assignment.override) {
      if (assignment.target.level !== "device") errors.push({ path: "$.override", message: "overrides are only allowed at device level" });
      if (typeof assignment.reason !== "string" || assignment.reason.trim() === "") errors.push({ path: "$.reason", message: "a device-level override needs an admin reason" });
    }
  }
  return { valid: errors.length === 0, errors };
}
