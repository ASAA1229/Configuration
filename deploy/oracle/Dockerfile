# Configuration server for the Oracle Always Free VM (Ubuntu 24.04, linux/arm64) behind the shared Caddy edge.
# Also serves the web apps (platform/web) at /admin/ and /portal/ on the same origin as the API (/api/v1).
# Standard library only: no npm install step. Builds for linux/arm64 and linux/amd64 (the base image index has both).
# Build context is the repository root:  docker build -f deploy/oracle/Dockerfile .
# The base image is pinned by digest and approved in policy/ (IIP-3, IIP-4); it is the same image as platform/server/Dockerfile.
FROM node:22.23.5-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
ARG CONFIG_BUILD_COMMIT=""
ENV NODE_ENV=production \
    NODE_NO_WARNINGS=1 \
    HOST=0.0.0.0 \
    PORT=8443 \
    DATA_DIR=/data \
    DB_PATH=/data/configuration.db \
    PACKAGE_STORE_DIR=/data/packages \
    SIGNING_KEY_PATH=/data/keys/server-signing.pem \
    BACKUP_DIR=/backups \
    CONFIG_BUILD_COMMIT=${CONFIG_BUILD_COMMIT}
WORKDIR /app
COPY platform/package.json platform/package.json
COPY platform/core platform/core
COPY platform/contracts platform/contracts
COPY platform/server platform/server
COPY platform/web platform/web
# platform/core validates with the shared schema validator from checks/ (no other file from checks/ is needed).
COPY checks/lib/schema.mjs checks/lib/schema.mjs
COPY deploy/ops/backup-lib.mjs deploy/ops/backup-lib.mjs
COPY deploy/oracle/sqlite-backup.mjs deploy/oracle/sqlite-backup.mjs
COPY deploy/oracle/backup-crypto.mjs deploy/oracle/backup-crypto.mjs
# Runtime data lives in volumes, never in the image: /data (database, packages, signing key) and /backups.
# Local runtime state that may sit in the build context is removed in case the ignore file was not applied.
RUN rm -rf platform/server/.data \
 && mkdir -p /data /backups \
 && chown -R node:node /data /backups
USER node
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8443)+'/api/v1/ready').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "platform/server/index.mjs"]
