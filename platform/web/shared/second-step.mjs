// The second step as a page of its own. A person who has to set up or use an authenticator comes here directly after
// sign-in, before the app asks the server for anything it would refuse. The server decides who needs it.
import { h, replaceChildren } from "./dom.mjs";
import { brand, switchAccountButton } from "./ui.mjs";
import { displayName } from "./config.mjs";

// { step, status } from GET /me/mfa. step is what is still missing: "enroll", "verify", "provider", "session", or null. An
// older server does not send it; the app then still comes here when the server refuses a request for this reason.
export async function neededStep(api) {
  try { const status = await api.get("/me/mfa"); return { step: status?.step ?? null, status }; } catch { return { step: null }; } // the app itself reports the problem
}

export const stepFor = (err) => (err?.code === "mfa_enrollment_required" ? "enroll" : err?.code === "mfa_required" ? "verify" : null);

const TEXT = {
  enroll: ["One more step: set up your authenticator", "Your company asks for a second step at sign-in. It takes about a minute, and you need your phone. Afterwards you go straight on."],
  verify: ["Enter your authenticator code", "Open your authenticator app and type the code it shows for this account."],
  provider: ["Sign in with your authenticator", "The company sign-in checks your second step. Sign in again and enter the code from your authenticator app."],
  session: ["Your sign-in cannot be confirmed", "The sign-in service did not send a session number, so the second step cannot be recorded. Ask the service desk to check the sign-in service."],
};

// Shows the step and resolves once the server accepts the session.
export async function secondStep(root, { api, oidc, subtitle, step, status }) {
  const { securityPage } = await import("./security-page.mjs");
  for (let need = step; need; { step: need, status } = await neededStep(api)) {
    const [title, text] = TEXT[need] ?? TEXT.verify;
    await new Promise((resolve) => {
      const shell = (...body) => replaceChildren(root, h("main", { class: "signin enter" }, h("div", { class: "card step-card" }, brand(subtitle), h("h1", {}, title), h("p", { class: "muted" }, text), ...body,
        h("p", { class: "small muted signed-in-as" }, `Signed in as ${displayName(oidc.claims)}.`), h("div", { class: "row center" }, switchAccountButton(oidc), h("button", { type: "button", class: "btn sm", onclick: () => oidc.logout() }, "Sign out")))));
      if (need === "provider" || need === "session") { shell(need === "provider" ? h("p", {}, h("button", { type: "button", class: "btn primary", onclick: () => oidc.login(globalThis.location.hash, { prompt: "login" }) }, "Sign in again")) : null); return; }
      securityPage(api, { embedded: true, status, onDone: resolve }).then((el) => { shell(el); el.querySelector("input,button")?.focus(); });
    });
  }
}
