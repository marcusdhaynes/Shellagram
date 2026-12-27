FROM node:22-bookworm-slim
WORKDIR /app
COPY package*.json ./
RUN npm ci --ignore-scripts --omit=dev
COPY . .
RUN mkdir -p /data && chown node:node /data
USER node
ENV PORT=3000 DB_PATH=/data/shellagram.sqlite PUBLIC_DIR=/app/public
EXPOSE 3000
VOLUME /data
CMD ["node","server.mjs"]
