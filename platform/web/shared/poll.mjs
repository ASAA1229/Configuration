// Health polling for the admin Monitoring view. No DOM: the caller renders.

export const HEALTH_POLL_MS = 30_000;
export const HEALTH_MAX_BACKOFF_MS = 5 * 60_000;
export const HEALTH_TIMEOUT_MS = 10_000;

// Polls `load` every `intervalMs` while the page is visible; after a failure the delay doubles up to `maxMs`, and the
// last error is shown. One request at a time, and stop() (or the element leaving the page) ends it for good.
export function pollHealth({ load, onData, onError, intervalMs = HEALTH_POLL_MS, maxMs = HEALTH_MAX_BACKOFF_MS, isActive = () => true, isHidden = () => false, timers = globalThis }) {
  let timer = null, stopped = false, delay = intervalMs;
  const schedule = () => { if (!stopped) timer = timers.setTimeout(tick, delay); };
  async function tick() {
    timer = null;
    if (stopped || !isActive()) { stop(); return; }
    if (isHidden()) { schedule(); return; }
    try { onData(await load()); delay = intervalMs; } catch (err) { onError(err); delay = Math.min(delay * 2, maxMs); }
    schedule();
  }
  function stop() { stopped = true; if (timer !== null) timers.clearTimeout(timer); timer = null; }
  schedule();
  return { stop, get delay() { return delay; } };
}
