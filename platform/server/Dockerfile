# Configuration backend image (local build, see deploy/local/compose.yml). Standard library only: no npm install step.
# The base image is pinned by digest and listed in policy/install-import-policy.json (IIP-3, IIP-4).
# Build context is the repository root: docker build -f platform/server/Dockerfile .
FROM node:22.23.5-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a
ENV NODE_ENV=production
WORKDIR /app
COPY platform/package.json platform/package.json
COPY platform/core platform/core
COPY platform/contracts platform/contracts
COPY platform/server platform/server
COPY platform/web platform/web
# platform/core imports the shared schema validator from checks/
COPY checks/lib/schema.mjs checks/lib/schema.mjs
# Runtime data (database, packages, signing key) lives in the /data volume, never in the image.
RUN mkdir -p /data && chown -R node:node /data
USER node
EXPOSE 8090
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8090)+'/api/v1/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "platform/server/index.mjs"]
