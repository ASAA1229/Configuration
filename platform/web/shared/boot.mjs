// Shared start-up: load config.json, run the OIDC flow, gate on role, and hand back an API client.
import { OidcClient } from "./oidc.mjs";
import { createApi } from "./api.mjs";
import { ACTIONS, extractRoles, can, roleName } from "./roles.mjs";
import { showSignIn, brand, restoreTheme, switchAccountButton } from "./ui.mjs";
import { neededStep, secondStep } from "./second-step.mjs";
import { h, replaceChildren } from "./dom.mjs";
import { selectConfig, probeApi, displayName, accountText } from "./config.mjs";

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

// Signed in, but without a role for this app. The dashboard and the portal share one sign-in session, so this is often simply
// the wrong account: the page names the account and the missing role, and offers the sign-in page to choose another one.
export function showNoAccess(root, { subtitle, title, claims, oidc, roles, requiredAction, message, other }) {
  const needed = ACTIONS[requiredAction] ?? [];
  const list = (r) => r.flatMap((x, i) => [i ? " or " : null, h("code", {}, x), ` (${roleName(x)})`]);
  const known = roles.filter((r) => roleName(r) !== r);
  replaceChildren(root, h("main", { class: "signin enter" }, h("div", { class: "card step-card" }, brand(subtitle),
    h("h1", {}, "No access"),
    h("dl", { class: "kv" }, h("dt", {}, "Signed in as"), h("dd", { id: "denied-account" }, h("strong", {}, accountText(claims))),
      h("dt", {}, "Role needed"), h("dd", { id: "denied-needed" }, list(needed)),
      h("dt", {}, "Your roles"), h("dd", {}, known.length ? known.flatMap((x, i) => [i ? ", " : null, h("code", {}, x), ` (${roleName(x)})`]) : "none for this platform")),
    h("p", { class: "muted" }, message),
    h("div", { class: "row center" }, switchAccountButton(oidc, "btn primary"), h("button", { type: "button", class: "btn", onclick: () => oidc.logout() }, "Sign out")),
    other && can(roles, other.action) ? h("p", { class: "card-more" }, h("a", { href: other.href }, other.label)) : null)));
  document.title = `No access · ${title}`;
}

// Resolves with { oidc, api, roles, claims, config } when signed in with the required permission; otherwise renders a screen and never resolves.
export async function boot({ root, subtitle, title, requiredAction, deniedMessage, other, onSecondFactor }) {
  restoreTheme();
  let config;
  try { config = await loadConfig(); } catch (e) {
    replaceChildren(root, h("main", { class: "signin" }, h("div", { class: "card" }, h("h1", {}, "Configuration problem"), h("p", {}, e.message))));
    return new Promise(() => {});
  }
  const base = location.origin + location.pathname;
  const oidc = new OidcClient({ issuer: config.issuer, clientId: config.clientId, audience: config.audience, redirectUri: base, postLogoutRedirectUri: base });
  const signInScreen = (message) => showSignIn(root, { title, subtitle, message, onSignIn: () => oidc.login("") });
  // Coming back from the sign-in page: ask whether the server is ready while the sign-in is being completed.
  let probe = !config.mock && new URLSearchParams(location.search).has("code") ? probeApi(config.apiBase) : null;
  let status;
  try { status = await oidc.start(); } catch (e) {
    signInScreen(e.message || "Sign-in failed.");
    return new Promise(() => {});
  }
  if (status === "redirecting") return new Promise(() => {});
  if (status === "signed-out") { signInScreen(); return new Promise(() => {}); }
  const roles = extractRoles(oidc.claims, config.clientId, config.rolesClaim), allowed = can(roles, requiredAction);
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
  const needed = allowed ? neededStep(api) : null; // asked next to the readiness check, not after it
  if (!config.mock) {
    probe ??= probeApi(config.apiBase);
    const state = await probe;
    if (state !== "ready") {
      showServerOffline(root, { subtitle, claims: oidc.claims, oidc, state });
      return new Promise(() => {});
    }
  }
  if (!allowed) {
    showNoAccess(root, { subtitle, title, claims: oidc.claims, oidc, roles, requiredAction, message: deniedMessage, other });
    return new Promise(() => {});
  }
  const step = await needed;
  if (step?.step) await secondStep(root, { api, oidc, subtitle, ...step });
  return { oidc, api, roles, claims: oidc.claims, config };
}
