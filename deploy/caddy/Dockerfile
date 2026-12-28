# Caddy com o plugin de rate limit (o Caddy oficial não traz a diretiva `rate_limit`).
# Plugin em versão fixa: o build na VPS não muda sozinho entre deploys.
FROM caddy:2-builder AS builder
RUN xcaddy build --with github.com/mholt/caddy-ratelimit@v0.1.0

FROM caddy:2
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
