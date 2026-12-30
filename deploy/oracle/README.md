# Configuration server on the Oracle Always Free VM

This kit runs the Configuration server (`platform/server`, Node standard library, SQLite through `node:sqlite`) in one container on the Oracle Always Free VM (Ubuntu 24.04, arm64). The same container serves the web apps from `platform/web` at `/admin/` and `/portal/`, on the same origin as the API (`/api/v1`).

The shared edge from the cloud repo (Caddy on the docker network `asaa-edge`) terminates TLS for `https://config.<ip-with-dashes>.sslip.io` and forwards to the service `configuration` on port 8443 over plain HTTP inside the network. This kit publishes no host port, so only containers on `asaa-edge` can reach the server.

Production runs this kit on the Oracle Always Free VM `144.24.159.137` (E2.1.Micro: x86_64, 1 GB RAM plus 2 GB swap) at `https://config.144-24-159-137.sslip.io`, with Auth0 sign-in. The files live in `/opt/asaa/configuration` on the VM (an unpacked `git archive`, not a clone: the VM holds no Git credential) and the edge in `/opt/asaa/edge`. There is no Render service for Configuration (owner decision): the server keeps its database, audit chain and signing key on persistent disk.

## Production storage

| Data | Where | Protection | Backup |
| --- | --- | --- | --- |
| Database (SQLite, WAL) | volume `asaa-configuration_config-data` at `/data/configuration.db` | written only by the `node` user in a read-only container | `VACUUM INTO` snapshot in `./backup.sh`; the audit log is part of it |
| Package artifacts | same volume, `/data/packages` | files written with mode 0600 | copied by `./backup.sh` |
| Server signing key (Ed25519) | same volume, `/data/keys/server-signing.pem` | file 0600, directory 0700 for a newly created key; never in the image (`Dockerfile.dockerignore` keeps keys and databases out of the build context) | copied by `./backup.sh` |
| Backups | volume `asaa-configuration_config-backups` at `/backups` | one encrypted file each once `BACKUP_PUBLIC_KEY` is set; plain folders before that, which hold user data and the signing key | copied off the VM by upload or `./pull-backup.sh` |

SQLite on a persistent volume is the production database. The server has no PostgreSQL driver (it uses `node:sqlite` from the Node standard library, with no npm dependencies), and one small VM with one writer does not need one. The compose project name is fixed (`asaa-configuration`), so rebuilding or moving the folder keeps the same volumes. `docker compose down -v` would delete them: never use `-v` here.

## Health

- `GET /api/v1/health`: liveness, always `{"status":"ok"}` while the process answers.
- `GET /api/v1/ready`: readiness. 200 `{"status":"ready"}` when the database answers and the signing key is loaded, otherwise 503. The checks are named, never their values. The container health check uses this endpoint.
- `GET /.well-known/asaa-service`: service manifest with the build commit, environment and check states.

## Keycloak (optional, local profile)

`identity/docker-compose.yml` runs Keycloak 26 for the laptop and LAN (`http://127.0.0.1:8280/realms/asaa`, `start-dev` with file storage). It is not deployed on the VM: Keycloak needs roughly 512 MB to 1 GB of heap plus a production database (PostgreSQL) and its own TLS host name, which does not fit next to the edge and this server in 1 GB of RAM. Production therefore uses Auth0 (`OIDC_ISSUER`). With `OIDC_ISSUER` empty, the server falls back to the `KEYCLOAK_*` settings unchanged, so the local profile keeps working. A hosted Keycloak would need a larger VM (for example the Always Free A1 shape), `start` (not `start-dev`) with `KC_DB=postgres`, `KC_HOSTNAME` set to its public HTTPS name, and the realm in `identity/realm` imported.

## Files

| File | Purpose |
| --- | --- |
| `Dockerfile` | Image built from the pinned, approved `node:22.23.5-alpine` digest (multi-arch, includes linux/arm64). Runs as the `node` user, health check on `/api/v1/health`. Build context is the repository root. |
| `Dockerfile.dockerignore` | Keeps local data, `.env` files, keys and databases out of the build context. |
| `compose.yaml` | Service `configuration` on the external network `asaa-edge`; named volumes `config-data` (database, packages, signing key) and `config-backups`; read-only root file system, all capabilities dropped. |
| `.env.example` | Setting names only. Copy to `.env` (git-ignored) and fill in. |
| `backup.sh` | Verified backup into the `config-backups` volume. Safe while the server runs. |
| `pull-backup.sh` | Run on the operator's machine: copies the newest encrypted backup there, checks it and reports it to the server. |
| `backup-crypto.mjs` | Encryption of backups (X25519 and AES-256-GCM, Node standard library) and the key generator. |
| `restore.sh` | Stops the server, restores a backup (old files kept aside), starts it again. |
| `install-backup-cron.sh` | Installs a daily 03:17 cron entry for `backup.sh` (idempotent). |
| `ship.sh` | Run on the operator's machine: ships one commit to the VM with `git archive` over SSH and rebuilds detached. |
| `sqlite-backup.mjs` | The backup tool both scripts run inside the container. |

## First start

On the VM, with Docker and the compose plugin installed, and the edge network already created by the cloud repo's edge stack:

```sh
git clone https://github.com/ASAA1229/Configuration.git && cd Configuration/deploy/oracle
cp .env.example .env    # then edit .env, see below
docker network inspect asaa-edge -f '{{(index .IPAM.Config 0).Subnet}}'   # use this for TRUSTED_PROXIES
docker compose up -d --build
docker compose ps        # STATUS shows (healthy) after about 20 seconds
```

On first start the server creates the SQLite database and its Ed25519 signing key in the `config-data` volume.

### Values for `.env`

For the public deployment with Auth0. None of these is a secret:

```sh
CONFIG_ENVIRONMENT=production
OIDC_ISSUER=https://dev-w6xjx46hg3jssm5m.us.auth0.com/
OIDC_AUDIENCE=https://asaa-api.asaa1229
OIDC_ROLES_CLAIM=https://asaa1229/roles
OIDC_CLAIM_NAMESPACE=https://asaa1229/
OIDC_ALLOWED_CLIENTS=Gfzphn65Vmfrw1PGEEwYJyyZ4HiWrkTH,7NnO2pvEmFWfckE6GS63qa2ClQx5tlxH
TRUSTED_PROXIES=<subnet of asaa-edge, for example 172.18.0.0/16>
PORTAL_URL=https://config.<ip-with-dashes>.sslip.io/portal/
```

- `OIDC_ISSUER` switches the server from Keycloak to provider-neutral OIDC. With it empty, the `KEYCLOAK_*` settings apply exactly as before.
- `OIDC_JWKS_URL` can stay empty: the server reads `jwks_uri` from the issuer's discovery document, and refuses one that is not on the issuer's origin.
- `TRUSTED_PROXIES` takes IPs or CIDR ranges. `X-Forwarded-For` is used only on connections from those addresses, and is read from the right, so a client cannot choose its own address. Left empty, the server logs and rate-limits by the proxy's address.
- `CORS_ALLOWED_ORIGINS` stays empty while the web apps are served by this container (same origin).
- `ASAA_SERVICE_TOKEN` and `KEYCLOAK_ADMIN_CLIENT_SECRET` are secrets. The owner adds them; leave them empty to keep those integrations off. While `KEYCLOAK_ADMIN_CLIENT_SECRET` is empty, account changes (turn off, turn on, sign out) wait in the server's queue. Once it is set, the server sends them on start and then every minute, less often (up to every 15 minutes) while the sign-in service fails.

## Sign-in with Auth0

The web apps pick the `hosted` block of `platform/web/{admin,portal}/config.json` on any public host name, so `config.<ip>.sslip.io` signs in with Auth0. The apps request the API audience `https://asaa-api.asaa1229`, which makes Auth0 return a JWT access token the server can verify. Roles come from the claim `https://asaa1229/roles`, which the post-login Action adds. Owner steps: [docs/deploy/AUTH0.md](../../docs/deploy/AUTH0.md).

## Backup and restore

```sh
./backup.sh            # keeps the newest 14; ./backup.sh 30 keeps 30
./restore.sh           # lists backups
./restore.sh 20261219T120000Z                              # a plain backup
./restore.sh 20261219T120000Z.cfgbak /dev/shm/key.pem      # an encrypted one
```

A backup is a consistent SQLite snapshot (`VACUUM INTO`), the package artifacts and the server signing key, with a SHA-256 manifest that is checked after writing and before restoring. With `BACKUP_PUBLIC_KEY` in `.env` each backup is one encrypted file and the private key is never on the VM; setting it up, the copy off the VM and the restore test are in [docs/deploy/PRODUCTION_SAFETY.md](../../docs/deploy/PRODUCTION_SAFETY.md). Keep plain backups private: they hold user data and the signing key, and the encryption of enrolled authenticator secrets is derived from that key. Restore moves the current database, its `-wal`/`-shm` files, packages and key aside as `*.pre-restore-<time>` instead of deleting them.

Schedule it once on the VM: `./install-backup-cron.sh` (daily, keeps 14). Copy backups off the VM as well, because the volume is on the same disk as the data. From the operator's machine:

```sh
deploy/oracle/pull-backup.sh ~/config-backups
```

## Updating

From a clone on the operator's machine, after the commit is on `main`:

```sh
ssh -i ~/.ssh/asaa1229_oracle ubuntu@144.24.159.137 'cd /opt/asaa/configuration/deploy/oracle && ./backup.sh'
git fetch origin && deploy/oracle/ship.sh origin/main
ssh -i ~/.ssh/asaa1229_oracle ubuntu@144.24.159.137 'tail -n 5 ~/config-deploy.log'
curl https://config.144-24-159-137.sslip.io/api/v1/ready
curl https://config.144-24-159-137.sslip.io/.well-known/asaa-service    # "commit" is the shipped commit
```

Database migrations run at start. The previous tree stays in `/opt/asaa/configuration.prev`: to roll back, ship the previous commit, or swap the folders and run `docker compose up -d --build` there.

## Local check (Windows, Docker Desktop)

```powershell
docker build -f deploy/oracle/Dockerfile -t config-oracle-test .
docker run -d --name config-oracle-test -p 127.0.0.1:18443:8443 config-oracle-test
curl http://127.0.0.1:18443/api/v1/health
docker rm -f config-oracle-test
```

`docker buildx build --platform linux/arm64 -f deploy/oracle/Dockerfile .` checks the arm64 build under emulation.
