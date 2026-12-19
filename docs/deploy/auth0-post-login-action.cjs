/**
 * Auth0 post-login Action for the Configuration platform. Paste this whole file into
 * Auth0 Dashboard > Actions > Library > Create Action (trigger: Login / Post Login), Deploy, then add it to the Login flow.
 *
 * Roles come from the user's app_metadata.roles (an array of strings, set by an administrator) and from Auth0 RBAC roles
 * assigned to the user. Only the Configuration roles below are passed on. They are added to the ID token (the web app shows
 * or hides screens with them) and to the access token (the server enforces them: OIDC_ROLES_CLAIM). Auth0 access tokens
 * carry no email, name or session id, so those are added to the access token under the same namespace
 * (OIDC_CLAIM_NAMESPACE) for linking the employee record and listing sessions.
 *
 * No secrets are used. Claim names must be namespaced URLs; this namespace is not a real web address.
 */
const NAMESPACE = "https://asaa1229/";
const CONFIGURATION_ROLES = ["config-admin", "config-helpdesk", "employee"];

exports.onExecutePostLogin = async (event, api) => {
  const fromMetadata = Array.isArray(event.user.app_metadata?.roles) ? event.user.app_metadata.roles : [];
  const fromRbac = Array.isArray(event.authorization?.roles) ? event.authorization.roles : [];
  const roles = [...new Set([...fromMetadata, ...fromRbac])].filter((r) => typeof r === "string" && CONFIGURATION_ROLES.includes(r));

  api.idToken.setCustomClaim(`${NAMESPACE}roles`, roles);
  api.accessToken.setCustomClaim(`${NAMESPACE}roles`, roles);

  if (event.user.email) {
    api.accessToken.setCustomClaim(`${NAMESPACE}email`, event.user.email);
    api.accessToken.setCustomClaim(`${NAMESPACE}email_verified`, event.user.email_verified === true);
  }
  if (event.user.name) api.accessToken.setCustomClaim(`${NAMESPACE}name`, event.user.name);
  if (event.session?.id) api.accessToken.setCustomClaim(`${NAMESPACE}sid`, event.session.id);
};
