// Single integration point with platform/core (policy engine, catalog, packages, rollout, signing libraries).
// Every other server module imports core functionality from here, never from ../core directly, so the dependency
// surface is one file. Core stores are in-memory; the server persists versions, packages and rollouts in SQLite.
//
// Signature conventions (set by platform/core, relied on by the agent):
//  - policy bundle: base64 Ed25519 over canonical JSON of { version, issuedAt, policies, ... } (signBundle)
//  - package: X-Package-Signature = base64 Ed25519 over canonical JSON of the package manifest (signManifest)

export {
  canonicalize,
  sha256Hex,
  compareVersions,
  signJson,
  verifyJson,
  validatePolicy,
  diffPolicies,
  effectivePolicy,
  evaluateAppAccess,
  evaluateCompliance,
  signBundle,
  verifyBundle,
  ingestPackage,
  buildManifest,
  signManifest,
  verifyManifest,
  verifyArtifact,
  createRollout,
  deviceRing,
  shouldReceive,
  offerFor,
  advance,
  completeRollout,
  pause,
  resume,
  recordResult,
  rollback,
  RINGS,
  createOverrideToken,
  verifyOverrideToken,
} from "../core/index.mjs";

export const coreStatus = () => ({ source: "platform/core" });
