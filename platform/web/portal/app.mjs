// Company portal: sign-in, then Apps, Install history, My devices.
import { boot } from "/shared/boot.mjs";
import { h, replaceChildren, fmtDate, fmtAgo, titleCase } from "/shared/dom.mjs";
import { brand, accountMenu, toast, toastError, badge, simpleTable, switchAccountButton } from "/shared/ui.mjs";
import { createPages } from "/shared/pages.mjs";
import { secondStep, stepFor } from "/shared/second-step.mjs";
import { accountText } from "/shared/config.mjs";
import { checkLabel, count as plural } from "/shared/wording.mjs";
import { describeError } from "/shared/api.mjs";
import { actionFor, filterCatalog, defaultVersionId, hintFor, complianceSummary } from "./logic.mjs";

const root = document.getElementById("root");
let asking = false, askSecondStep = null;
const { api, claims, oidc, config } = await boot({
  onSecondFactor: (err) => askSecondStep?.(err),
  root, title: "Company portal", subtitle: "Company portal", requiredAction: "portal.view",
  deniedMessage: "The company portal is for employees. The role is given in the sign-in service; a role label on the employee record does not count. If this is your work account, ask an administrator to add the role.",
  other: { action: "admin.view", href: "/admin/", label: "Open the administrator dashboard instead" },
});

const PAGES = { apps: "Apps", history: "Install history", devices: "My devices", security: "Security" };
const timers = [];
const main = h("main", { id: "main", tabindex: "-1" });
const nav = h("nav", { class: "pnav", "aria-label": "Main" }, Object.entries(PAGES).filter(([k]) => k !== "security").map(([k, t]) => h("a", { href: `#/${k}`, dataset: { route: k } }, t)));
const pages = createPages({ main, writes: api.writes });
const account = accountMenu({ name: claims.name ?? accountText(claims), email: claims.email ?? claims.preferred_username, role: "Employee", oidc, links: [{ label: PAGES.security, href: "#/security", route: "security" }] });
const shell = h("div", {},
  h("a", { class: "skip-link", href: "#main", onclick: (e) => { e.preventDefault(); main.focus(); } }, "Skip to content"), pages.bar, pages.live,
  config.mock ? h("div", { class: "banner-test", role: "note" }, "MOCK MODE: TEMPORARY / TEST DATA. Nothing here is real.") : null,
  h("header", { class: "pbar" }, brand("Company portal"), nav, h("span", { class: "spacer" }), account), main);
replaceChildren(root, shell);

// The server asks for the second step while the portal is open: ask for it here, then go on with the same page.
askSecondStep = async (err) => {
  if (asking || location.hash.startsWith("#/security")) return;
  asking = true; pages.clear();
  await secondStep(root, { api, oidc, subtitle: "Company portal", step: stepFor(err) });
  asking = false; replaceChildren(root, shell); route();
};

const noRecord = () => h("div", { class: "card stack" }, h("h1", {}, "Your employee record is not active"),
  h("p", {}, "You are signed in as ", h("strong", {}, accountText(claims)), ". The portal needs an active employee record with this email address. Ask an administrator to add or activate it under Employees."),
  h("div", { class: "row" }, h("button", { type: "button", class: "btn primary", onclick: () => route() }, "Try again"), switchAccountButton(oidc, "btn")));
const errBox = (e, retry) => e?.code === "employee_not_active" ? noRecord() : h("div", { class: "alert bad", role: "alert" }, h("p", {}, describeError(e)), h("button", { type: "button", class: "btn sm", onclick: () => (retry ?? route)() }, "Try again"));

// ---------- Apps ----------
async function appsPage(deviceId) {
  const data = await api.get("/portal/catalog", { deviceId });
  const state = { q: "", category: "", compatibleOnly: false };
  const grid = h("div", { class: "grid cols-3" });
  const count = h("p", { class: "muted small", role: "status", "aria-live": "polite" });
  const categories = [...new Set(data.items.map((a) => a.category))].sort();

  function card(app) {
    let selected = defaultVersionId(app);
    const sel = h("select", { id: `v-${app.id}`, "aria-label": `Version of ${app.name}` }, app.versions.map((v) => h("option", { value: v.id, selected: v.id === selected }, `${v.version}${v.compatible ? "" : " (not compatible)"}${v.id === app.installedVersionId ? " (installed)" : ""}`)));
    const button = h("button", { type: "button", class: "btn primary" });
    const note = h("p", { class: "small muted" });
    const refresh = () => {
      const a = actionFor(app, selected);
      button.textContent = a.kind === "install" || a.kind === "update" ? `${a.label} ${app.name}` : a.label;
      button.disabled = a.disabled; button.className = `btn ${a.disabled ? "" : "primary"}`;
      button.setAttribute("aria-label", `${a.label} ${app.name}`);
      note.textContent = a.reason ?? ""; note.hidden = !a.reason;
    };
    sel.addEventListener("change", () => { selected = sel.value; refresh(); });
    button.addEventListener("click", async () => {
      const a = actionFor(app, selected); if (a.disabled) return;
      button.disabled = true;
      try {
        const r = await api.post("/portal/install-requests", config.mock ? { applicationId: app.id, versionId: selected } : { packageId: selected, deviceId: data.device?.id });
        app.pendingRequestId = r.id; refresh();
        toast(`${a.label} requested for ${app.name}. Your device will pick it up shortly; follow progress under Install history.`);
      } catch (e) { toastError(e); refresh(); }
    });
    refresh();
    const compat = app.blockedReason ? null : app.compatible ? null : badge("not compatible with your device", "bad");
    return h("article", { class: "card app-card" }, h("div", { class: "row between" }, h("h3", {}, app.name), badge(app.category, "info")),
      app.vendor ? h("p", { class: "small muted" }, app.vendor) : null, app.description ? h("p", {}, app.description) : null,
      h("div", { class: "row" }, compat, app.deprecated ? badge("deprecated", "warn") : null, app.installedVersionId ? badge("installed", "ok") : null),
      app.versions.length > 1 ? h("div", { class: "field" }, h("label", { for: `v-${app.id}` }, "Version"), sel) : h("p", { class: "small muted" }, `Version ${app.versions[0]?.version ?? "not available"}`), note, h("span", { class: "spacer" }), button);
  }

  function draw() {
    const items = filterCatalog(data.items, state);
    replaceChildren(grid, items.map(card));
    count.textContent = items.length ? plural(items.length, "app") : "";
    if (!items.length) grid.append(h("div", { class: "card empty" }, data.items.length ? "No apps match your search. Try another word or category." : data.device ? "No apps are available for this device yet. Ask the service desk if you expected one." : "Apps appear here once your device is approved."));
  }
  const search = h("input", { id: "app-q", type: "search", placeholder: "Search apps", oninput: (e) => { state.q = e.target.value; draw(); } });
  const cat = h("select", { id: "app-cat", onchange: (e) => { state.category = e.target.value; draw(); } }, h("option", { value: "" }, "All categories"), categories.map((c) => h("option", { value: c }, c)));
  const compat = h("input", { id: "app-compat", type: "checkbox", onchange: (e) => { state.compatibleOnly = e.target.checked; draw(); } });
  // Installs go to one device; with several approved devices the employee chooses which.
  const devSel = (data.devices?.length ?? 0) > 1 ? h("div", { class: "field" }, h("label", { for: "app-device" }, "Device"), h("select", { id: "app-device", onchange: (e) => open("apps", () => appsPage(e.target.value)) }, data.devices.map((d) => h("option", { value: d.id, selected: d.id === data.device.id }, d.name)))) : null;
  draw();
  return h("div", { class: "stack tight" }, h("h1", {}, "Apps"),
    h("p", { class: "muted small" }, data.device ? `Showing apps approved for you and compatible with ${data.device.name} (${data.device.os}).` : ["You do not have an approved device yet, so you cannot install apps. ", h("a", { href: "#/devices" }, "See My devices"), "."]),
    data.device && data.notice ? h("div", { class: "alert warn", role: "status" }, data.notice) : null,
    h("div", { class: "toolbar" }, devSel, h("div", { class: "field" }, h("label", { for: "app-q", class: "visually-hidden" }, "Search apps"), search), h("div", { class: "field" }, h("label", { for: "app-cat", class: "visually-hidden" }, "Category"), cat),
      h("div", { class: "field" }, h("label", { class: "inline-field", for: "app-compat" }, compat, "Only apps that work on my device"))), count, grid);
}

// ---------- History ----------
async function historyPage() {
  const body = h("div"); let timer, left = false, shown = null;
  async function load() {
    try {
      const d = await api.get("/portal/history");
      const open = d.items.some((r) => ["requested", "in_progress"].includes(r.status));
      const same = JSON.stringify(d.items) === shown; shown = JSON.stringify(d.items);
      if (!same) replaceChildren(body, d.items.length ? simpleTable("Newest first", ["App", "Version", "Type", "Device", "Requested", "Status", "Message"],
        d.items.map((r) => [h("strong", {}, r.applicationName), r.version, titleCase(r.action), r.deviceName ?? "—", fmtDate(r.requestedAt), badge(r.status), r.message || "—"]))
        : h("div", { class: "empty card" }, h("p", {}, "You have not requested any installs yet."), h("a", { class: "btn primary", href: "#/apps" }, "Browse apps")));
      clearTimeout(timer); if (open && !left) timer = setTimeout(load, 3000);
    } catch (e) { if (shown === null) throw e; shown = ""; replaceChildren(body, errBox(e, load)); }
  }
  timers.push(() => { left = true; clearTimeout(timer); });
  await load();
  return h("div", { class: "stack tight" }, h("h1", {}, "Install history"), h("p", { class: "muted small" }, "The agent on your device carries out your requests. This page updates by itself."), body);
}

// ---------- Devices ----------
async function devicesPage() {
  const me = await api.get("/portal/me");
  return h("div", { class: "stack tight" }, h("h1", {}, "My devices"),
    h("p", { class: "muted small" }, `${me.employee.name} · ${me.employee.department ?? "No department"} · ${me.employee.email}`),
    me.devices.length ? h("div", { class: "grid cols-2" }, me.devices.map((d) => {
      const s = complianceSummary(d);
      return h("article", { class: "card" }, h("div", { class: "row between" }, h("h2", {}, d.name), badge(d.status)),
        h("p", { class: "small muted" }, `${d.os} ${d.osVersion} · last check-in ${fmtAgo(d.lastCheckInAt)}`),
        h("div", { class: `alert ${s.tone}`, role: "status" }, s.text),
        d.complianceIssues?.length ? h("ul", { class: "issues" }, d.complianceIssues.map((i) => h("li", {}, h("strong", {}, i.code && checkLabel(i.code) !== i.message && !i.hint ? `${checkLabel(i.code)}: ${i.message}` : i.message), h("p", { class: "hint" }, "How to fix: ", hintFor(i))))) : null);
    })) : h("div", { class: "card empty" }, h("p", {}, "No devices are registered to you yet."), h("p", {}, "Ask the service desk for an enrollment token, then register this computer with it. It appears here for approval.")));
}

// ---------- Router ----------
const LOAD = { apps: () => appsPage(), history: historyPage, devices: devicesPage, security: async () => (await import("/shared/security-page.mjs")).securityPage(api) };
const open = (key, load = LOAD[key]) => pages.show({ key: `#/${key}`, title: PAGES[key], load, onError: (e) => errBox(e), keep: key !== "security" }); // keys and recovery codes are never kept
async function route() {
  if (asking) return;
  timers.splice(0).forEach((f) => f());
  const name = location.hash.replace(/^#\/?/, "").split(/[/?]/)[0];
  const key = Object.hasOwn(PAGES, name) ? name : "apps";
  for (const a of shell.querySelectorAll("a[data-route]")) { if (a.dataset.route === key) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); }
  document.title = `${PAGES[key]} · Configuration Company Portal`;
  await open(key);
}
addEventListener("hashchange", route);
route();
