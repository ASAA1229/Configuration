// Administrator dashboard shell: sign-in, sidebar navigation, hash router.
import { boot } from "/shared/boot.mjs";
import { h, replaceChildren } from "/shared/dom.mjs";
import { brand, initTheme, toast, confirmDialog } from "/shared/ui.mjs";
import { can, primaryRoleLabel } from "/shared/roles.mjs";
import { describeError } from "/shared/api.mjs";
import { ROUTES } from "./views/index.mjs";

const root = document.getElementById("root");

function parseHash() {
  const raw = location.hash.replace(/^#\/?/, "");
  const [path, qs] = raw.split("?");
  const [name, ...rest] = (path || "overview").split("/");
  return { name: ROUTES[name] ? name : "overview", rest, params: Object.fromEntries(new URLSearchParams(qs ?? "")) };
}

let secondFactor = null; // set when the server asks for the second step while a page loads
const session = await boot({
  onSecondFactor: (err) => { secondFactor = err; },
  root,
  title: "Administrator dashboard",
  subtitle: "Administrator",
  requiredAction: "admin.view",
  deniedMessage: "Your account does not have an administrator or helpdesk role for this dashboard. Employees can use the company portal instead.",
});

const { api, roles, claims, oidc, config } = session;
const leaveHooks = [];
const ctx = {
  api, roles, config, me: claims.sub,
  can: (a) => can(roles, a),
  toast, confirm: confirmDialog,
  refresh: () => route(),
  go: (hash) => { location.hash = hash; },
  onLeave: (fn) => leaveHooks.push(fn),
};

const nav = h("nav", { class: "sidebar", id: "sidebar", "aria-label": "Main" });
const list = h("ul");
for (const [key, def] of Object.entries(ROUTES)) if (!def.action || can(roles, def.action)) list.append(h("li", {}, h("a", { href: `#/${key}`, dataset: { route: key } }, def.title)));
nav.append(h("p", { class: "who small" }, `Signed in as ${claims.name ?? claims.preferred_username ?? "you"}`), list);

const main = h("main", { id: "main", tabindex: "-1" });
const themeBtn = h("button", { type: "button", class: "btn sm", "aria-label": "Dark mode", "aria-pressed": "false" }, "Dark mode");
const menuBtn = h("button", { type: "button", class: "btn sm menu-btn", "aria-controls": "sidebar", "aria-expanded": "false", onclick: () => {
  const open = nav.classList.toggle("open"); menuBtn.setAttribute("aria-expanded", String(open));
} }, "Menu");

replaceChildren(root,
  h("a", { class: "skip-link", href: "#main", onclick: (e) => { e.preventDefault(); main.focus(); } }, "Skip to content"),
  config.mock ? h("div", { class: "banner-test", role: "note" }, "MOCK MODE: TEMPORARY / TEST DATA. Nothing here is real.") : null,
  h("div", { class: "shell" },
    h("header", { class: "topbar" }, menuBtn, brand("Administrator"), h("span", { class: "spacer" }),
      h("span", { class: "small role" }, h("span", { class: "name" }, claims.name ?? claims.preferred_username ?? "Signed in", " · "), h("span", { class: "badge info" }, primaryRoleLabel(roles))),
      themeBtn, h("button", { type: "button", class: "btn sm", onclick: () => oidc.logout() }, "Sign out")),
    nav, main));
initTheme(themeBtn);

const secondFactorPrompt = (err) => h("div", { class: "alert warn", role: "alert" }, h("p", {}, describeError(err)),
  h("a", { class: "btn sm primary", href: "#/security" }, err.code === "mfa_required" ? "Enter your code" : "Set up your authenticator"));

let navSeq = 0;
async function route() {
  leaveHooks.splice(0).forEach((f) => { try { f(); } catch { /* ignore */ } });
  const { name, rest, params } = parseHash();
  const def = ROUTES[name];
  for (const a of nav.querySelectorAll("a")) { if (a.dataset.route === name) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); }
  nav.classList.remove("open"); menuBtn.setAttribute("aria-expanded", "false");
  document.title = `${def.title} · Configuration Administrator`;
  const mine = ++navSeq;
  secondFactor = null;
  replaceChildren(main, h("div", { class: "loading" }, "Loading…"));
  try {
    if (def.action && !can(roles, def.action)) throw new Error(`Your role cannot open ${def.title}. Ask an administrator.`);
    const view = await def.load();
    const el = await view.render({ ...ctx, params, rest });
    if (mine !== navSeq) return;
    replaceChildren(main, secondFactor ? secondFactorPrompt(secondFactor) : el);
    main.focus({ preventScroll: true });
  } catch (err) {
    if (mine !== navSeq) return;
    if (secondFactor) { replaceChildren(main, secondFactorPrompt(secondFactor)); return; }
    replaceChildren(main, h("div", { class: "alert bad", role: "alert" }, h("p", {}, describeError(err)), h("button", { type: "button", class: "btn sm", onclick: () => route() }, "Try again")));
  }
}
addEventListener("hashchange", route);
route();
