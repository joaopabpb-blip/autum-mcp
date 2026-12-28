# autum-mcp — imagem de produção (VPS). Nunca construir no Mac de 4 GB: build e run só na VPS.
# Node 24 LTS: mesma major do runtime em que a suíte roda (agy-node 24.x); tira tipos de .ts sem flag.
FROM node:24-alpine AS build
WORKDIR /app
COPY package.json ./
COPY vendor ./vendor
COPY src ./src
# Painel gerado a partir do código desta imagem (não confia no dist/ do repositório).
RUN node --no-warnings src/build-html.ts

FROM node:24-alpine
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=18492 \
    PLUGIN_DATA=/data
WORKDIR /app
COPY --from=build --chown=node:node /app/package.json ./package.json
COPY --from=build --chown=node:node /app/vendor ./vendor
COPY --from=build --chown=node:node /app/src ./src
COPY --from=build --chown=node:node /app/dist ./dist
RUN mkdir -p /data && chown node:node /data
USER node
EXPOSE 18492
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -qO- http://127.0.0.1:18492/healthz >/dev/null || exit 1
CMD ["node", "--no-warnings", "src/server.ts", "--http-only"]
