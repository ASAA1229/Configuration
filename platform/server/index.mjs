// Entry point: node platform/server/index.mjs (npm start). Configuration comes from the environment only.

import { createApp } from "./app.mjs";

const app = createApp();
const url = await app.listen();
console.log(JSON.stringify({ ts: new Date().toISOString(), level: "info", msg: "ready", url }));

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, async () => {
    await app.close();
    process.exit(0);
  });
}
