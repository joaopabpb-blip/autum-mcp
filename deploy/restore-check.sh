#!/usr/bin/env bash
# Teste de restauração: pega o backup mais recente (local, ou do off-site com --remote), decifra,
# restaura num Postgres descartável sem rede e confere as tabelas do app. Não toca no banco de produção.
# Rodar na VPS como root (cron.d semanal). Saída 0 = backup restaurável.
set -Eeuo pipefail
IFS=$'\n\t'
trap 'echo "restore-check.sh: erro na linha $LINENO (saída $?)" >&2' ERR

PG_IMAGE="${PG_IMAGE:-postgres:16-alpine}"
FROM_REMOTE=0
[ "${1:-}" = "--remote" ] && FROM_REMOTE=1

# shellcheck source=deploy/_backup-env.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_backup-env.sh"
load_backup_conf

WORK="$(mktemp -d /var/tmp/autum-restore.XXXXXX)"
NAME="autum-restore-check-$$"
cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

if [ "$FROM_REMOTE" -eq 1 ]; then
  : "${RCLONE_REMOTE:?defina RCLONE_REMOTE em $BACKUP_CONF}"
  LATEST="$(rclone lsf --files-only --include "${DB_NAME}-*.dump.gpg" "$RCLONE_REMOTE/" | sort | tail -n 1)"
  [ -n "$LATEST" ] || { echo "Nenhum backup no off-site." >&2; exit 1; }
  rclone copy "$RCLONE_REMOTE/$LATEST" "$WORK/"
  rclone copy "$RCLONE_REMOTE/$LATEST.sha256" "$WORK/"
  SRC="$WORK/$LATEST"
  (cd "$WORK" && sed "s#  .*/#  #" "$LATEST.sha256" | sha256sum -c -)
else
  SRC="$(find "$BACKUP_DIR" -name "${DB_NAME}-*.dump.gpg" -type f | sort | tail -n 1)"
  [ -n "$SRC" ] || { echo "Nenhum backup local em $BACKUP_DIR." >&2; exit 1; }
  sha256sum -c "$SRC.sha256"
fi
echo "backup: $SRC"

gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$BACKUP_PASS_FILE" -d -o "$WORK/db.dump" "$SRC"

docker run -d --name "$NAME" --network none \
  -e POSTGRES_PASSWORD=restorecheck -e POSTGRES_DB="$DB_NAME" "$PG_IMAGE" >/dev/null
# Pronto = aceita TCP: no primeiro boot a imagem sobe um servidor temporário só no socket Unix (initdb),
# e pg_isready sem -h responderia antes do servidor definitivo.
ready=0
for i in $(seq 1 30); do
  if docker exec "$NAME" pg_isready -h 127.0.0.1 -U postgres -d "$DB_NAME" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
[ "$ready" -eq 1 ] || { echo "Postgres descartável não ficou pronto em 60 s." >&2; exit 1; }
docker cp "$WORK/db.dump" "$NAME:/tmp/db.dump"
docker exec "$NAME" pg_restore -U postgres -d "$DB_NAME" --no-owner --no-privileges --exit-on-error /tmp/db.dump

missing=0
for table in oauth_users converted_resources resource_sections audit_logs oauth_clients oauth_refresh_tokens; do
  if [ "$(docker exec "$NAME" psql -U postgres -d "$DB_NAME" -tAc "SELECT to_regclass('public.$table') IS NOT NULL")" != t ]; then
    echo "tabela ausente no backup: $table" >&2
    missing=$((missing + 1))
  fi
done
USERS="$(docker exec "$NAME" psql -U postgres -d "$DB_NAME" -tAc 'SELECT count(*) FROM oauth_users')"
[ "$missing" -eq 0 ] || exit 1
echo "restore ok: $(basename "$SRC") — $USERS usuário(s), tabelas do app presentes"
