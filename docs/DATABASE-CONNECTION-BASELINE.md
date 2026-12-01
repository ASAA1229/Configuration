# Local database connection baseline

Use separate databases per application and keep connection settings in that application's ignored local environment file. Do not copy credentials into source, logs, screenshots or documentation. URL-encode reserved characters in connection-string credentials.

| Application | Database | Local provider endpoint | Scope in this phase |
| --- | --- | --- | --- |
| ASAA | `asaa` | PostgreSQL `127.0.0.1:5433` | Existing PostgreSQL schema/migrations |
| Templates | `templates` and `templates_test` | PostgreSQL `127.0.0.1:5433` | Existing Prisma schema/migrations |
| JARVIS | `jarvis` per configured provider | PostgreSQL `5433`, MySQL `3306`, MongoDB `27017` | Opt-in connection checks; existing MySQL/MongoDB mirror behavior remains separate |
| api | `api` per configured provider | PostgreSQL `5433`, MySQL `3306`, MongoDB `27017` | Opt-in connection checks only |
| Portfolio | `portfolio` | PostgreSQL `127.0.0.1:5433` | Opt-in connection check only; files and content remain in local-disk/R2 storage |

`npm run db:check` in JARVIS, api and Portfolio checks only configured endpoints using read-only ping queries. Unconfigured providers are reported as `not_configured`; failed probes return sanitized error codes and never print connection strings. These probes do not create databases, tables or migrations.

The `organization` folder is governance documentation, not a running service, so it has no database connection. For future applications, add only the provider URLs that app needs, give it its own lowercase database name, and approve a schema before introducing migrations or moving data.

For hosted deployments, use environment secrets and provider-specific networking/TLS settings rather than the local loopback endpoints in the examples. Portfolio's current Cloudflare/R2 runtime cannot use a direct Node TCP PostgreSQL connection; choose a compatible hosted data API or runtime before adding live database persistence.
