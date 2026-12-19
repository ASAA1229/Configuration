# Configuration server on the Oracle Always Free VM

This kit runs the Configuration server (`platform/server`, Node standard library, SQLite through `node:sqlite`) in one container on the Oracle Always Free VM (Ubuntu 24.04, arm64). The same container serves the web apps from `platform/web` at `/admin/` and `/portal/`, on the same origin as the API (`/api/v1`).

The shared edge from the cloud repo (Caddy on the docker network `asaa-edge`) terminates TLS for `https://config.<ip-with-dashes>.sslip.io` and forwards to the service `configuration` on port 8443 over plain HTTP inside the network. This kit publishes no host port, so only containers on `asaa-edge` can reach the server.

The VM does not exist yet, so nothing here has run on Oracle. The image was built locally with Docker Desktop for linux/amd64 and for linux/arm64 (under emulation). For both builds the server was started inside the image, and `/api/v1/health` returned 200 and `/admin/` was served. The compose file passes `docker compose config`, but `docker compose up` has not been tried end to end, because Docker Desktop on the build machine could not start containers.

## Files

| File | Purpose |
| --- | --- |
| `Dockerfile` | Image built from the pinned, approved `node:22.23.5-alpine` digest (multi-arch, includes linux/arm64). Runs as the `node` user, health check on `/api/v1/health`. Build context is the repository root. |
| `Dockerfile.dockerignore` | Keeps local data, `.env` files, keys and databases out of the build context. |
| `compose.yaml` | Service `configuration` on the external network `asaa-edge`; named volumes `config-data` (database, packages, signing key) and `config-backups`; read-only root file system, all capabilities dropped. |
| `.env.example` | Setting names only. Copy to `.env` (git-ignored) and fill in. |
| `backup.sh` | Verified backup into the `config-backups` volume. Safe while the server runs. |
| `restore.sh` | Stops the server, restores a backup (old files kept aside), starts it again. |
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
- `ASAA_SERVICE_TOKEN` and `KEYCLOAK_ADMIN_CLIENT_SECRET` are secrets. The owner adds them; leave them empty to keep those integrations off.

## Sign-in with Auth0

The web apps pick the `hosted` block of `platform/web/{admin,portal}/config.json` on any public host name, so `config.<ip>.sslip.io` signs in with Auth0. The apps request the API audience `https://asaa-api.asaa1229`, which makes Auth0 return a JWT access token the server can verify. Roles come from the claim `https://asaa1229/roles`, which the post-login Action adds. Owner steps: [docs/deploy/AUTH0.md](../../docs/deploy/AUTH0.md).

## Backup and restore

```sh
./backup.sh            # keeps the newest 14; ./backup.sh 30 keeps 30
./restore.sh           # lists backups
./restore.sh 20261219T120000Z
docker compose cp configuration:/backups/20261219T120000Z ./20261219T120000Z   # copy one off the VM
```

A backup is a consistent SQLite snapshot (`VACUUM INTO`), the package artifacts and the server signing key, with a SHA-256 manifest that is checked after writing and before restoring. Keep backups private: they hold user data and the signing key, and the encryption of enrolled authenticator secrets is derived from that key. Restore moves the current database, its `-wal`/`-shm` files, packages and key aside as `*.pre-restore-<time>` instead of deleting them.

## Updating

```sh
git pull && docker compose up -d --build
```

Database migrations run at start. Take a backup first.

## Local check (Windows, Docker Desktop)

```powershell
docker build -f deploy/oracle/Dockerfile -t config-oracle-test .
docker run -d --name config-oracle-test -p 127.0.0.1:18443:8443 config-oracle-test
curl http://127.0.0.1:18443/api/v1/health
docker rm -f config-oracle-test
```

`docker buildx build --platform linux/arm64 -f deploy/oracle/Dockerfile .` checks the arm64 build under emulation.
