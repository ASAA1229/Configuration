// Single entry for the Configuration core domain libraries (no HTTP, no dependencies). See JSDoc in each module.
//
// util:      canonicalize(value) -> string; sha256Hex(data); hashJson(v); signJson(v, privPem) -> b64; verifyJson(v, sig, pubPem) -> bool;
//            generateSigningKeyPair() -> {publicKey, privateKey}; compareVersions(a, b)
// policy:    validatePolicy(p); validateAssignment(a); effectivePolicy(device, employee, assignments, opts) -> {policy, sources, conflicts, emergencyOverride};
//            evaluateCompliance(effective, report, opts) -> {compliant, failures, actions}; evaluateApplications(effective, inventory) -> {unauthorized, blocked, allowed, actions};
//            evaluateAppAccess(effective, {app, employee, device, deviceCompliant}); createPolicyStore(); diffPolicies(a, b); signBundle/verifyBundle;
//            createOverrideToken(opts, privPem); verifyOverrideToken(token, pubPem, ctx)
// registry:  validateRegistrySettings(settings); registryValueProblems(v); mergeRegistryValues(lists); evaluateRegistryDrift(desired, observed)
// catalog:   createCatalog() -> {addApplication, setAvailability, addVersion, transition, get, catalogFor(employee, device), history}
// packages:  ingestPackage(meta); buildManifest(record); signManifest(m, privPem); verifyManifest(signed, pubPem); verifyArtifact(stream, expected);
//            createIntegrityStream(expected); verifyDelivery(d); installPlan / updatePlan / removalPlan
// rollout:   createRollout(o); shouldReceive; offerFor; pause; resume; advance; completeRollout; recordResult; rollback; deviceBucket; updateHistory
// audit:     createAuditLog(); makeAuditEntry(entries, event); verifyAuditChain(entries)
export * from "./util.mjs";
export * from "./audit.mjs";
export * from "./override.mjs";
export * from "./policy-schemas.mjs";
export * from "./policy.mjs";
export * from "./registry.mjs";
export * from "./policy-store.mjs";
export * from "./catalog.mjs";
export * from "./packages.mjs";
export * from "./rollout.mjs";
