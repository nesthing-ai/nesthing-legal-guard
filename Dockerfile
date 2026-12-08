# Multi-stage lightweight build for nesthing-legal-guard (zero external dependencies)
FROM node:22-alpine AS verifier

WORKDIR /build
COPY package.json tsconfig.json ./
COPY src ./src
COPY tests ./tests

# Verify TypeScript syntax & full test suite during image build (fail-closed)
RUN node --test tests/*.test.ts

FROM node:22-alpine AS runtime

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8080

WORKDIR /app

COPY --chown=node:node package.json ./
COPY --chown=node:node src ./src

USER node

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 8080) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "src/server/http-adapter.ts"]
