// Shared start-up: load config.json, run the OIDC flow, gate on role, and hand back an API client.
import { OidcClient } from "./oidc.mjs";
import { createApi } from "./api.mjs";
import { extractRoles, can } from "./roles.mjs";
import { showSignIn, brand } from "./ui.mjs";
import { h, replaceChildren } from "./dom.mjs";
import { selectConfig, probeApi, displayName } from "./config.mjs";

async function loadConfig() {
  const res = await fetch("config.json", { cache: "no-store" });
  if (!res.ok) throw new Error("Could not load config.json");
  return selectConfig(await res.json(), location.hostname);
}

// Signed in, but the Configuration server does not answer (for example the hosted site before the server is online).
function showServerOffline(root, { subtitle, claims, oidc, state = "offline" }) {
  const message = state === "not_ready"
    ? "The Configuration server is running but not ready (its database or signing key is unavailable), so there is nothing to show here. Your sign-in worked; please try again later."
    : "The Configuration server could not be reached, so there is nothing to show here. Your sign-in worked; please try again later.";
  replaceChildren(root, h("main", { class: "signin" }, h("div", { class: "card" }, brand(subtitle),
    h("h1", {}, "Signed in"),
    h("p", {}, `Signed in as ${displayName(claims)}.`),
    h("div", { class: "alert warn", role: "status" }, message),
    h("div", { class: "row" },
      h("button", { type: "button", class: "btn primary", onclick: () => location.reload() }, "Try again"),
      h("button", { type: "button", class: "btn", onclick: () => oidc.logout() }, "Sign out")))));
}

// Resolves with { oidc, api, roles, claims, config } when signed in with the required permission; otherwise renders a screen and never resolves.
export async function boot({ root, subtitle, title, requiredAction, deniedMessage, onSecondFactor }) {
  let config;
  try { config = await loadConfig(); } catch (e) {
    replaceChildren(root, h("main", { class: "signin" }, h("div", { class: "card" }, h("h1", {}, "Configuration problem"), h("p", {}, e.message))));
    return new Promise(() => {});
  }
  const base = location.origin + location.pathname;
  const oidc = new OidcClient({ issuer: config.issuer, clientId: config.clientId, audience: config.audience, redirectUri: base, postLogoutRedirectUri: base });
  const signInScreen = (message) => showSignIn(root, { title, subtitle, message, onSignIn: () => oidc.login("") });
  let status;
  try { status = await oidc.start(); } catch (e) {
    signInScreen(e.message || "Sign-in failed.");
    return new Promise(() => {});
  }
  if (status === "redirecting") return new Promise(() => {});
  if (status === "signed-out") { signInScreen(); return new Promise(() => {}); }
  if (!config.mock) {
    const state = await probeApi(config.apiBase);
    if (state !== "ready") {
      showServerOffline(root, { subtitle, claims: oidc.claims, oidc, state });
      return new Promise(() => {});
    }
  }
  const roles = extractRoles(oidc.claims, config.clientId, config.rolesClaim);
  if (!can(roles, requiredAction)) {
    replaceChildren(root, h("main", { class: "signin" }, h("div", { class: "card" }, h("h1", {}, "No access"), h("p", {}, deniedMessage),
      h("button", { type: "button", class: "btn", onclick: () => oidc.logout() }, "Sign out"))));
    return new Promise(() => {});
  }
  const api = createApi({
    baseUrl: config.apiBase,
    contract: config.mock ? "mock" : "platform",
    getToken: () => oidc.getAccessToken(),
    onSecondFactor,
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
