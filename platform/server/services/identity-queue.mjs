// The background worker of the server, used for identity-provider changes and for the webhook.
// Sends waiting identity-provider changes automatically: once when the server starts, then at a fixed interval, and less
// often after failures. One timer, set again only after a run has ended, so runs never overlap. Logs carry counts only.

export function createIdentityQueueWorker({ name = "identity queue", configured, flush, logger, intervalMs, maxDelayMs = 15 * 60_000, setTimer = setTimeout, clearTimer = clearTimeout }) {
  let started = false;
  let timer = null;
  let current = null;
  let delay = intervalMs;

  const slower = () => { delay = Math.min(delay * 2, maxDelayMs); };
  async function run() {
    try {
      const items = await flush({ shouldStop: () => !started });
      const sent = items.filter((i) => i.status === "done").length;
      const failed = items.filter((i) => i.status === "failed").length;
      if (failed) slower(); else delay = intervalMs;
      if (sent || failed) logger[failed ? "warn" : "info"](`${name} run`, { sent, failed, nextRunSeconds: Math.round(delay / 1000) });
    } catch (err) {
      if (!started) return; // the server is closing
      slower();
      logger.error(`${name} run stopped`, { error: err?.code ?? err?.name ?? "Error" });
    }
  }
  function schedule(ms) {
    timer = setTimer(() => {
      if (!started) return undefined;
      current = run().finally(() => { current = null; if (started) schedule(delay); });
      return current;
    }, ms);
    timer.unref?.();
  }

  return {
    start() { if (configured && !started) { started = true; schedule(0); } },
    // Lets the change in progress finish, for at most graceMs. An unfinished change stays in the queue for the next start.
    async stop({ graceMs = 5000 } = {}) {
      started = false;
      clearTimer(timer);
      if (!current) return;
      let grace;
      await Promise.race([current, new Promise((r) => { grace = setTimeout(r, graceMs); })]);
      clearTimeout(grace);
    },
    running: () => started,
  };
}
