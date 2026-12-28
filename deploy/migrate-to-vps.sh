#!/usr/bin/env bash
# Envia a revisão commitada (git archive HEAD) para a VPS e sobe o compose. Roda no Mac (bash 3.2 ok).
# Uso: deploy/migrate-to-vps.sh deploy@IP        (SSH_KEY=~/.ssh/vps_autum por padrão)
# Só arquivos versionados vão: .env, deploy/prod.env, .data, bancos e node_modules nunca saem do Mac.
# Na VPS: /opt/autum-mcp/releases/<sha>, /opt/autum-mcp/current -> release, segredos em /opt/autum-mcp/shared.
set -Eeuo pipefail
IFS=$'\n\t'
trap 'echo "migrate-to-vps.sh: erro na linha $LINENO (saída $?)" >&2' ERR

TARGET="${1:-}"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/vps_autum}"
APP_ROOT="${APP_ROOT:-/opt/autum-mcp}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ -z "$TARGET" ]; then
  echo "Uso: $0 deploy@IP" >&2
  exit 2
fi
cd "$ROOT"
if [ -n "$(git status --porcelain)" ]; then
  echo "Árvore com mudanças não commitadas: o deploy envia só o HEAD. Commite ou descarte antes." >&2
  git status --short >&2
  exit 1
fi

SHA="$(git rev-parse --short=12 HEAD)"
RELEASE="$APP_ROOT/releases/$SHA"
SSH_OPTS=(-i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new)
TMP_TAR="$(mktemp "${TMPDIR:-/tmp}/autum-release.XXXXXX")"
trap 'rm -f "$TMP_TAR"' EXIT

echo "== empacotando $SHA"
git archive --format=tar -o "$TMP_TAR" HEAD
# Manifesto: o que foi enviado, para conferir na VPS.
git ls-files | sed 's/^/  /' >"$TMP_TAR.manifest"
trap 'rm -f "$TMP_TAR" "$TMP_TAR.manifest"' EXIT

echo "== enviando para $TARGET:$RELEASE"
ssh "${SSH_OPTS[@]}" "$TARGET" "mkdir -p '$RELEASE'"
ssh "${SSH_OPTS[@]}" "$TARGET" "tar -x -C '$RELEASE'" <"$TMP_TAR"
{
  echo "revisao: $SHA"
  echo "enviado_em: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "arquivos:"
  cat "$TMP_TAR.manifest"
} | ssh "${SSH_OPTS[@]}" "$TARGET" "cat > '$RELEASE/MANIFEST.txt'"

echo "== ativando release e subindo o compose"
ssh "${SSH_OPTS[@]}" "$TARGET" "bash -s" -- "$APP_ROOT" "$RELEASE" "$SHA" <<'REMOTE'
set -Eeuo pipefail
APP_ROOT="$1"; RELEASE="$2"; SHA="$3"
for f in .env prod.env; do
  if [ ! -s "$APP_ROOT/shared/$f" ]; then
    echo "Falta $APP_ROOT/shared/$f (ver deploy/RUNBOOK_HOSTINGER.md, passo 2)." >&2
    exit 1
  fi
done
ln -sfn "$APP_ROOT/shared/.env" "$RELEASE/.env"
ln -sfn "$APP_ROOT/shared/prod.env" "$RELEASE/deploy/prod.env"
ln -sfn "$RELEASE" "$APP_ROOT/current"
cd "$APP_ROOT/current"
APP_VERSION="$SHA" docker compose --env-file deploy/prod.env -f docker-compose.prod.yml up -d --build --remove-orphans
for i in $(seq 1 30); do
  state="$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose --env-file deploy/prod.env -f docker-compose.prod.yml ps -q app)" 2>/dev/null || echo starting)"
  if [ "$state" = healthy ]; then
    echo "app healthy ($SHA)"
    exit 0
  fi
  sleep 4
done
docker compose --env-file deploy/prod.env -f docker-compose.prod.yml logs --tail 80 app >&2
echo "app não ficou healthy em 2 min." >&2
exit 1
REMOTE

echo "deploy ok: $SHA. Conferir: curl -fsS https://<MCP_DOMAIN>/healthz"
