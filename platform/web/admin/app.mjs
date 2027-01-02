// Administrator dashboard shell: sign-in, sidebar navigation, hash router.
import { boot } from "/shared/boot.mjs";
import { h, replaceChildren } from "/shared/dom.mjs";
import { brand, accountMenu, icon, toast, confirmDialog } from "/shared/ui.mjs";
import { createPages } from "/shared/pages.mjs";
import { secondStep, stepFor } from "/shared/second-step.mjs";
import { accountText } from "/shared/config.mjs";
import { can, primaryRoleLabel } from "/shared/roles.mjs";
import { describeError } from "/shared/api.mjs";
import { ROUTES, MENU_ROUTES } from "./views/index.mjs";

const root = document.getElementById("root");

function parseHash() {
  const raw = location.hash.replace(/^#\/?/, "");
  const [path, qs] = raw.split("?");
  const [name, ...rest] = (path || "overview").split("/");
  return { name: ROUTES[name] ? name : "overview", rest, params: Object.fromEntries(new URLSearchParams(qs ?? "")) };
}

let secondFactor = null; // set when the server asks for the second step while the dashboard is open
const session = await boot({
  onSecondFactor: (err) => { secondFactor = err; askSecondStep?.(); },
  root,
  title: "Administrator dashboard",
  subtitle: "Administrator",
  requiredAction: "admin.view",
  deniedMessage: "This dashboard is for administrators and the helpdesk. The role is given in the sign-in service, not here. Employees use the company portal.",
  other: { action: "portal.view", href: "/portal/", label: "Open the company portal instead" },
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
for (const [key, def] of Object.entries(ROUTES)) if (!MENU_ROUTES.includes(key) && (!def.action || can(roles, def.action))) list.append(h("li", {}, h("a", { href: `#/${key}`, dataset: { route: key } }, def.title)));
nav.append(list);

const main = h("main", { id: "main", tabindex: "-1" });
const openMenu = (open) => { nav.classList.toggle("open", open); menuBtn.setAttribute("aria-expanded", String(open)); };
const menuBtn = h("button", { type: "button", class: "btn icon-btn menu-btn", "aria-label": "Menu", "aria-controls": "sidebar", "aria-expanded": "false", onclick: () => openMenu(!nav.classList.contains("open")) }, icon("menu"));
nav.addEventListener("keydown", (e) => { if (e.key === "Escape") { openMenu(false); menuBtn.focus(); } });
const pages = createPages({ main, writes: api.writes });
const account = accountMenu({ name: claims.name ?? accountText(claims), email: claims.email ?? claims.preferred_username, role: primaryRoleLabel(roles), oidc,
  links: MENU_ROUTES.map((key) => ({ label: ROUTES[key].title, href: `#/${key}`, route: key })) });
const shell = h("div", {},
  h("a", { class: "skip-link", href: "#main", onclick: (e) => { e.preventDefault(); main.focus(); } }, "Skip to content"), pages.bar, pages.live,
  config.mock ? h("div", { class: "banner-test", role: "note" }, "MOCK MODE: TEMPORARY / TEST DATA. Nothing here is real.") : null,
  h("div", { class: "shell" }, h("header", { class: "topbar" }, menuBtn, brand("Administrator"), h("span", { class: "spacer" }), account), nav, main));
replaceChildren(root, shell);

// The server asks for the second step (again) in the middle of the work: ask for it here, then go on with the same page.
let asking = false;
async function askSecondStep() {
  if (asking || parseHash().name === "security") return;
  asking = true; pages.clear(); document.querySelectorAll("dialog").forEach((d) => d.close());
  await secondStep(root, { api, oidc, subtitle: "Administrator", step: stepFor(secondFactor) });
  asking = false; replaceChildren(root, shell); route();
}

const problem = (err) => h("div", { class: "alert bad", role: "alert" }, h("p", {}, describeError(err)), h("button", { type: "button", class: "btn sm", onclick: () => route() }, "Try again"));

async function route() {
  if (asking) return;
  leaveHooks.splice(0).forEach((f) => { try { f(); } catch { /* ignore */ } });
  const { name, rest, params } = parseHash();
  const def = ROUTES[name];
  for (const a of shell.querySelectorAll("a[data-route]")) { if (a.dataset.route === name) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); }
  openMenu(false);
  document.title = `${def.title} · Configuration Administrator`;
  await pages.show({
    key: location.hash || "#/overview", title: def.title, keep: name !== "security", onError: problem, // keys and recovery codes are never kept
    load: async () => {
      if (def.action && !can(roles, def.action)) throw new Error(`Your role cannot open ${def.title}. Ask an administrator.`);
      const view = await def.load();
      return view.render({ ...ctx, params, rest });
    },
  });
}
addEventListener("hashchange", route);
await route();
// The other pages' code is fetched while nothing else happens, so that opening one only waits for its data.
(globalThis.requestIdleCallback ?? ((f) => setTimeout(f, 500)))(() => { for (const r of Object.values(ROUTES)) r.load().catch(() => {}); });
