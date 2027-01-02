// Page switching for the dashboard and the portal. The old page stays until the new one is complete (or a placeholder is
// due), a page seen before is shown at once while it is read again, and a refresh keeps what is on screen.
// Kept pages live in memory only. They are dropped after any change, on sign-out, and after five minutes.
import { h, replaceChildren } from "./dom.mjs";
import { settled, pageSkeleton } from "./ui.mjs";

const PLACEHOLDER_AFTER_MS = 120;
const KEEP_MS = 5 * 60_000;
const KEEP_MAX = 12;

// writes(): a number that grows with every change made through the API client.
export function createPages({ main, writes = () => 0, now = () => Date.now() }) {
  const bar = h("div", { class: "busy-bar", "aria-hidden": "true" });
  const live = h("div", { class: "visually-hidden", role: "status", "aria-live": "polite" });
  const kept = new Map();
  let seq = 0, current = null;

  const recall = (key) => {
    const k = kept.get(key);
    if (k && k.writes === writes() && now() - k.at < KEEP_MS) return k.el;
    kept.delete(key);
    return null;
  };
  const put = (el, animate) => { replaceChildren(main, el); el.classList?.toggle("enter", Boolean(animate)); };

  // load() resolves with the page element. onError(err) returns the element to show instead. Resolves true when shown.
  async function show({ key, title, load, onError, keep = true }) {
    const mine = ++seq, refresh = key === current;
    const old = refresh ? null : recall(key);
    const focused = globalThis.document?.activeElement;
    let timer = null;
    bar.classList.add("on"); main.setAttribute("aria-busy", "true");
    if (old) { old.inert = true; put(old, true); globalThis.scrollTo?.(0, 0); } // visible at once, usable when it is current
    else if (!refresh) timer = setTimeout(() => { put(pageSkeleton(title), true); globalThis.scrollTo?.(0, 0); }, PLACEHOLDER_AFTER_MS);
    let el, failed = false;
    try { el = await load(); await settled(); } catch (err) { el = onError(err); failed = true; }
    clearTimeout(timer);
    if (mine !== seq) return false;
    bar.classList.remove("on"); main.removeAttribute("aria-busy");
    put(el, !old && !refresh);
    current = failed ? null : key;
    kept.delete(key);
    if (keep && !failed) { kept.set(key, { el, writes: writes(), at: now() }); if (kept.size > KEEP_MAX) kept.delete(kept.keys().next().value); }
    if (!refresh) { globalThis.scrollTo?.(0, 0);
      const at = globalThis.document?.activeElement; // somebody who went on to another control keeps the focus there
      if (!at || at === focused || at === globalThis.document.body) main.focus({ preventScroll: true });
      live.textContent = failed ? "" : `${title} loaded`; }
    return true;
  }
  return { show, bar, live, clear: () => { kept.clear(); current = null; } };
}
