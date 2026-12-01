// Starts a DISPOSABLE ASAA API container for the live ASAA-client test (CFG-I03) and prints how to run the test.
//   node asaa-live-up.mjs up   --asaa <path to apps/ap-api of the ASAA clone> [--port 55481] [--name cfg5-asaa] [--image asaa-api:0.2.0]
//   node asaa-live-up.mjs down [--name cfg5-asaa]
// Needs a running disposable Keycloak (KC_TEST_BASE, KC_TEST_ADMIN_USER, KC_TEST_ADMIN_PASSWORD; loopback only). The ASAA source is
// mounted READ-ONLY over the image's installed package (PYTHONPATH), the database is a throwaway SQLite file inside the container
// (migrated with the branch's alembic revisions, then seeded with TEMPORARY / TEST DATA by seed.py). Tokens are verified by ASAA
// with the realm's RS256 public key taken from the live Keycloak JWKS (the container cannot reach the host loopback for JWKS URL
// fetching, and ASAA only allows https or 127.0.0.1/localhost JWKS URLs).
import { spawnSync } from "node:child_process";
import { createPublicKey, randomBytes } from "node:crypto";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ISSUER, createUser, deleteCreatedUsers, login, rawSecret, codeFor } from "../live-kit.mjs";

const args = process.argv.slice(2);
const cmd = args[0];
const opt = (n, d) => { const i = args.indexOf(n); return i > 0 ? args[i + 1] : d; };
const name = opt("--name", "cfg5-asaa");
const port = Number(opt("--port", "55481"));
if (port < 55480) throw new Error("use ports 55480 and up");
const docker = (...a) => spawnSync("docker", a, { encoding: "utf8", env: process.env });

if (cmd === "down") { console.log(docker("rm", "-f", name).stdout.trim()); process.exit(0); }
if (cmd !== "up") { console.error("usage: asaa-live-up.mjs up|down"); process.exit(2); }

const apDir = resolve(opt("--asaa", ""));
const seed = join(dirname(fileURLToPath(import.meta.url)), "seed.py");
// 1. org_id as issued by the realm (the ASAA API scopes every row by it) and the realm's signing key.
const secret = rawSecret();
const u = await createUser({ groups: ["employees"], otpSecret: secret });
const r = await login(u, { client: "asaa-portal", redirect: "http://127.0.0.1:5173/cb", otp: () => codeFor(secret) });
if (!r.ok) throw new Error("could not obtain a token to read org_id");
await deleteCreatedUsers();
const jwks = await (await fetch(`${ISSUER}/protocol/openid-connect/certs`)).json();
const jwk = jwks.keys.find((k) => k.use === "sig" && k.alg === "RS256");
const pem = createPublicKey({ key: jwk, format: "jwk" }).export({ type: "spki", format: "pem" });

docker("rm", "-f", name);
const env = { ...process.env, ASAA_AP_JWT_PUBLIC_KEY: pem };
const run = spawnSync("docker", ["run", "-d", "--name", name, "-p", `127.0.0.1:${port}:8000`,
  "-v", `${apDir}:/branch:ro`, "-v", `${seed}:/seed/seed.py:ro`, "-w", "/branch",
  "-e", "PYTHONPATH=/branch/src", "-e", "ASAA_AP_DATABASE_URL=sqlite:////tmp/live.db", "-e", `ASAA_AP_JWT_ISSUER=${ISSUER}`,
  "-e", "ASAA_AP_JWT_AUDIENCE=asaa-api", "-e", "ASAA_AP_JWT_PUBLIC_KEY", "-e", `SEED_ORG=${r.claims.org_id}`, "-e", "SEED_DB=/tmp/live.db",
  "-e", "PYTHONDONTWRITEBYTECODE=1", opt("--image", "asaa-api:0.2.0"),
  "sh", "-c", "alembic -c /branch/alembic.ini upgrade head && python /seed/seed.py && uvicorn asaa_ap.main:app --host 0.0.0.0 --port 8000"], { encoding: "utf8", env });
if (run.status !== 0) throw new Error(run.stderr);
for (let i = 0; i < 90; i++) {
  try { if ((await fetch(`http://127.0.0.1:${port}/health`)).ok) { console.log(`ASAA API ready on http://127.0.0.1:${port} (container ${name}); org_id=${r.claims.org_id}`); process.exit(0); } } catch { /* starting */ }
  await new Promise((res) => setTimeout(res, 2000));
}
console.error(docker("logs", "--tail", "40", name).stdout, docker("logs", "--tail", "40", name).stderr);
process.exit(1);
void randomBytes;
