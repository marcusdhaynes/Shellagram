# Supply NODE_IMAGE as an independently verified immutable node:22 image digest.
ARG NODE_IMAGE
FROM ${NODE_IMAGE}
WORKDIR /srv
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --omit=dev --no-audit --no-fund
COPY telegram.mjs ./
COPY drafts/owner-only-telegram.mjs drafts/owner-only-consent-http.mjs drafts/owner-pilot-runtime.mjs drafts/private-owner-live-client.mjs ./drafts/
RUN mkdir -p /data && chown node:node /data && chmod 0700 /data
USER node
VOLUME ["/data"]
EXPOSE 3443
CMD ["node","drafts/owner-pilot-runtime.mjs"]
