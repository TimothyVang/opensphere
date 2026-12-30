FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json tsconfig.json ./
RUN npm install --no-audit --no-fund
COPY apps ./apps
COPY packages ./packages
COPY skills ./skills
RUN npm run build

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8443
COPY --from=builder /app/package.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/apps/server ./apps/server
COPY --from=builder /app/apps/web/dist ./apps/web/dist
COPY --from=builder /app/packages ./packages
COPY --from=builder /app/skills ./skills
EXPOSE 8443
HEALTHCHECK --interval=15s --timeout=3s CMD wget -qO- http://127.0.0.1:8443/healthz || exit 1
CMD ["npx", "tsx", "apps/server/src/index.ts"]
