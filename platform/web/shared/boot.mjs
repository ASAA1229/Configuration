// Shared start-up: load config.json, run the OIDC flow, gate on role, and hand back an API client.
import { OidcClient } from "./oidc.mjs";
import { createApi } from "./api.mjs";
import { extractRoles, can } from "./roles.mjs";
import { showSignIn } from "./ui.mjs";
import { h, replaceChildren } from "./dom.mjs";

async function loadConfig() {
  const res = await fetch("config.json", { cache: "no-store" });
  if (!res.ok) throw new Error("Could not load config.json");
  const cfg = await res.json();
  if (!cfg.issuer || !cfg.clientId) throw new Error("config.json needs issuer and clientId");
  return { apiBase: "/api/v1", ...cfg };
}

// Resolves with { oidc, api, roles, claims, config } when signed in with the required permission; otherwise renders a screen and never resolves.
export async function boot({ root, subtitle, title, requiredAction, deniedMessage }) {
  let config;
  try { config = await loadConfig(); } catch (e) {
    replaceChildren(root, h("main", { class: "signin" }, h("div", { class: "card" }, h("h1", {}, "Configuration problem"), h("p", {}, e.message))));
    return new Promise(() => {});
  }
  const base = location.origin + location.pathname;
  const oidc = new OidcClient({ issuer: config.issuer, clientId: config.clientId, redirectUri: base, postLogoutRedirectUri: base });
  const signInScreen = (message) => showSignIn(root, { title, subtitle, message, onSignIn: () => oidc.login("") });
  let status;
  try { status = await oidc.start(); } catch (e) {
    signInScreen(e.message || "Sign-in failed.");
    return new Promise(() => {});
  }
  if (status === "redirecting") return new Promise(() => {});
  if (status === "signed-out") { signInScreen(); return new Promise(() => {}); }
  const roles = extractRoles(oidc.claims, config.clientId);
  if (!can(roles, requiredAction)) {
    replaceChildren(root, h("main", { class: "signin" }, h("div", { class: "card" }, h("h1", {}, "No access"), h("p", {}, deniedMessage),
      h("button", { type: "button", class: "btn", onclick: () => oidc.logout() }, "Sign out"))));
    return new Promise(() => {});
  }
  const api = createApi({
    baseUrl: config.apiBase,
    contract: config.mock ? "mock" : "platform",
    getToken: () => oidc.getAccessToken(),
    onUnauthorized: () => {
      // Re-authenticate once; if the server keeps rejecting a fresh sign-in, stop instead of looping.
      let last = 0;
      try { last = Number(sessionStorage.getItem("asaa.cfg.reauth") ?? 0); sessionStorage.setItem("asaa.cfg.reauth", String(Date.now())); } catch { /* ignore */ }
      if (Date.now() - last < 15_000) return;
      oidc.accessToken = null; oidc.login(location.hash);
    },
  });
  return { oidc, api, roles, claims: oidc.claims, config };
}
