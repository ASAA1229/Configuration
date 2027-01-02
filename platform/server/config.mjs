// Environment-driven configuration. Names are documented in .env.example; values are never logged.
// The server never reads .env files itself: the operator (or process manager) provides the environment.

import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const SERVER_DIR = dirname(fileURLToPath(import.meta.url));
export const MIGRATIONS_DIR = join(SERVER_DIR, "migrations");

const list = (value, fallback = []) => (value === undefined || value === "" ? fallback : value.split(",").map((s) => s.trim()).filter(Boolean));
const int = (value, fallback) => {
  const n = Number.parseInt(value ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
};

export function loadConfig(env = process.env, overrides = {}) {
  const dataDir = env.DATA_DIR ? resolve(env.DATA_DIR) : join(SERVER_DIR, ".data");
  const p = (value, fallback) => (value ? (isAbsolute(value) ? value : resolve(value)) : fallback);
  const issuer = env.KEYCLOAK_ISSUER || "";
  const cfg = {
    host: env.HOST || "127.0.0.1",
    port: Number.parseInt(env.PORT ?? "8443", 10) || 8443,
    logLevel: env.LOG_LEVEL || "info",
    dataDir,
    dbPath: p(env.DB_PATH, join(dataDir, "configuration.db")),
    backupDir: p(env.BACKUP_DIR, join(dataDir, "backups")),
    packageStoreDir: p(env.PACKAGE_STORE_DIR, join(dataDir, "packages")),
    signingKeyPath: p(env.SIGNING_KEY_PATH, join(dataDir, "keys", "server-signing.pem")),
    signingNextKeyPath: p(env.SIGNING_NEXT_KEY_PATH, ""),
    signingNextActivatesAt: env.SIGNING_NEXT_ACTIVATES_AT || "",
    trustedPackageKeysDir: p(env.PACKAGE_TRUSTED_KEYS_DIR, ""),
    corsAllowedOrigins: list(env.CORS_ALLOWED_ORIGINS),
    maxJsonBodyBytes: int(env.MAX_JSON_BODY_BYTES, 1024 * 1024),
    maxArtifactBytes: int(env.MAX_ARTIFACT_BYTES, 512 * 1024 * 1024),
    timestampWindowSeconds: int(env.TIMESTAMP_WINDOW_SECONDS, 300),
    keycloak: {
      issuer,
      jwksUrl: env.KEYCLOAK_JWKS_URL || (issuer ? `${issuer.replace(/\/$/, "")}/protocol/openid-connect/certs` : ""),
      allowedClients: list(env.KEYCLOAK_ALLOWED_CLIENTS, ["config-admin", "config-portal"]),
      adminClientId: env.KEYCLOAK_ADMIN_CLIENT_ID || "",
      adminClientSecret: env.KEYCLOAK_ADMIN_CLIENT_SECRET || "",
    },
    // Provider-neutral user-token verification (for example Auth0). Used instead of the Keycloak settings only when
    // OIDC_ISSUER is set; Keycloak stays the default. See resolveUserAuth().
    oidc: {
      issuer: env.OIDC_ISSUER || "",
      audiences: list(env.OIDC_AUDIENCE),
      jwksUrl: env.OIDC_JWKS_URL || "",
      allowedClients: list(env.OIDC_ALLOWED_CLIENTS),
      rolesClaim: env.OIDC_ROLES_CLAIM || "",
      claimNamespace: env.OIDC_CLAIM_NAMESPACE || "",
    },
    // Reverse proxies (IPs or CIDR ranges) whose X-Forwarded-For header is believed. Empty: the header is ignored.
    trustedProxies: list(env.TRUSTED_PROXIES),
    sessionIdleMinutes: int(env.SESSION_IDLE_MINUTES, 480),
    identityQueueIntervalMs: 60_000, // how often waiting sign-in account changes are sent (services/identity-queue.mjs)
    requireMfa: env.REQUIRE_PLATFORM_MFA === "true",
    // Single source of truth for the second factor. "keycloak": the company login (realm flow asaa-browser, password + TOTP, which
    // the realm tags amr=otp) is the only factor and the platform honours that assertion. "platform": the platform's own TOTP
    // (needed only where the realm's config clients do not emit amr yet, and for the offline tests).
    mfaSource: env.MFA_SOURCE === "keycloak" ? "keycloak" : "platform",
    portalUrl: env.PORTAL_URL || "",
    autoSuspendOnTamper: env.AUTO_SUSPEND_ON_TAMPER === "true",
    uninstallUnassigned: env.UNINSTALL_UNASSIGNED === "true",
    // Four-eyes policy change control: create/publish/rollback become change requests that a different admin approves.
    policyApprovalRequired: env.POLICY_APPROVAL_REQUIRED === "true",
    // Outbound webhook for alerts and the SIEM feed (services/webhook.mjs). Off while the address is empty.
    webhook: { url: env.ALERT_WEBHOOK_URL || "", secret: env.ALERT_WEBHOOK_SECRET || "", send: list(env.ALERT_WEBHOOK_SEND, ["audit", "events", "alerts"]), intervalMs: 30_000 },
    // The oldest a good backup may be before the server reports it. Production always checks; elsewhere 0 turns it off.
    backupMaxAgeHours: int(env.BACKUP_MAX_AGE_HOURS, env.CONFIG_ENVIRONMENT === "production" ? 26 : 0),
    webRoot: p(env.WEB_ROOT, resolve(SERVER_DIR, "..", "web")),
    asaa: { baseUrl: env.ASAA_API_BASE_URL || "", serviceToken: env.ASAA_SERVICE_TOKEN || "" },
  };
  return deepMerge(cfg, overrides);
}

function deepMerge(base, extra) {
  const out = { ...base };
  for (const [k, v] of Object.entries(extra)) {
    out[k] = v && typeof v === "object" && !Array.isArray(v) && typeof base[k] === "object" && !Array.isArray(base[k]) ? deepMerge(base[k], v) : v;
  }
  return out;
}

// The settings the user-token verifier runs with. OIDC_ISSUER selects the provider-neutral mode (issuer, audience,
// JWKS from OIDC_JWKS_URL or discovery, roles from OIDC_ROLES_CLAIM). Otherwise the Keycloak settings apply unchanged:
// JWKS at {issuer}/protocol/openid-connect/certs, roles from realm_access.roles, token issued to an allowed client.
export function resolveUserAuth(cfg) {
  const o = cfg.oidc ?? {};
  if (o.issuer) {
    return {
      provider: "oidc",
      issuer: o.issuer,
      jwksUrl: o.jwksUrl || "",
      discovery: !o.jwksUrl,
      audiences: o.audiences ?? [],
      allowedClients: o.allowedClients ?? [],
      rolesClaim: o.rolesClaim || "",
      claimNamespace: o.claimNamespace || "",
    };
  }
  const k = cfg.keycloak ?? {};
  return { provider: "keycloak", issuer: k.issuer || "", jwksUrl: k.jwksUrl || "", discovery: false, audiences: [], allowedClients: k.allowedClients ?? [], rolesClaim: "", claimNamespace: "" };
}

// The security switches as the server applies them, with a plain warning for each one that leaves a gap. No values.
export function securityPosture(cfg) {
  const warnings = [];
  if (!cfg.requireMfa) warnings.push({ setting: "REQUIRE_PLATFORM_MFA", message: "The server does not ask for a second factor. Administrators can work with a password alone unless the sign-in service asks for more." });
  if (!cfg.policyApprovalRequired) warnings.push({ setting: "POLICY_APPROVAL_REQUIRED", message: "One administrator can change policies without a second person." });
  if (!cfg.autoSuspendOnTamper) warnings.push({ setting: "AUTO_SUSPEND_ON_TAMPER", message: "A device that reports tampering keeps its access until somebody suspends it." });
  if (cfg.requireMfa && cfg.mfaSource === "keycloak" && resolveUserAuth(cfg).provider === "oidc") warnings.push({ setting: "MFA_SOURCE", message: "The server relies on the sign-in service to confirm the second factor (the amr claim in the access token). Auth0 does not add it, so everybody is refused until it does. Use MFA_SOURCE=platform." });
  return { requirePlatformMfa: cfg.requireMfa, policyApprovalRequired: cfg.policyApprovalRequired, autoSuspendOnTamper: cfg.autoSuspendOnTamper, mfaSource: cfg.mfaSource, warnings };
}

// Safe view of the configuration for status endpoints: booleans only, never values.
export function configSummary(cfg) {
  return {
    keycloakJwtVerification: Boolean(resolveUserAuth(cfg).issuer),
    keycloakAdmin: Boolean(cfg.keycloak.adminClientId && cfg.keycloak.adminClientSecret && cfg.keycloak.issuer),
    asaaIntegration: Boolean(cfg.asaa.baseUrl && cfg.asaa.serviceToken),
    corsOrigins: cfg.corsAllowedOrigins.length,
  };
}
