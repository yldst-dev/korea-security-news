FROM node:24-alpine AS builder
WORKDIR /app
RUN npm install -g pnpm@10.13.1
COPY package.json pnpm-lock.yaml tsconfig.json ./
RUN pnpm install --frozen-lockfile
COPY src ./src
COPY test ./test
RUN pnpm build && pnpm prune --prod

FROM node:24-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV TZ=Asia/Seoul
ENV SQLITE_DB_PATH=/app/data/news.db
RUN apk add --no-cache tzdata && mkdir -p /app/data && chown -R node:node /app
COPY --from=builder --chown=node:node /app/package.json ./package.json
COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/dist ./dist
USER node
VOLUME ["/app/data"]
HEALTHCHECK --interval=60s --timeout=5s --start-period=30s --retries=3 CMD node -e "const fs=require('node:fs');const t=Number(fs.readFileSync('/tmp/crawler-heartbeat','utf8'));const maxAge=Math.max(Number(process.env.POLL_INTERVAL_MINUTES||5)*3,20)*60000;if(!Number.isFinite(t)||Date.now()-t>maxAge)process.exit(1);"
CMD ["node", "dist/src/main.js"]
