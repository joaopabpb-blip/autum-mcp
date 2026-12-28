#!/usr/bin/env bash
# Backup diário do Postgres: pg_dump (formato custom) → cifrado com gpg AES-256 (integridade incluída)
# → cópia local em /var/backups/autum → envio off-site via rclone. Rodar na VPS como root (cron.d).
# Config em /etc/autum/backup.env (root, chmod 600), ver deploy/backup.env.example:
#   RCLONE_REMOTE=r2:autum-backups   RETENTION_DAYS=30   LOCAL_RETENTION_DAYS=7
# Passphrase em /etc/autum/backup.pass (root, chmod 600). Cópia dela fica no gerenciador de senhas do dono:
# sem ela nenhum backup abre. Caminhos e checagem dos dois arquivos: deploy/_backup-env.sh.
set -Eeuo pipefail
IFS=$'\n\t'
trap 'echo "backup-pg.sh: erro na linha $LINENO (saída $?)" >&2' ERR

DB_USER="${DB_USER:-autum}"
# shellcheck source=deploy/_backup-env.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_backup-env.sh"
load_backup_conf
: "${RCLONE_REMOTE:?defina RCLONE_REMOTE em $BACKUP_CONF}"

PG_CONTAINER="$(docker ps -q \
  --filter label=com.docker.compose.project=autum-mcp \
  --filter label=com.docker.compose.service=postgres)"
if [ -z "$PG_CONTAINER" ]; then
  echo "Container do Postgres (projeto autum-mcp) não está rodando." >&2
  exit 1
fi

umask 077
mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$BACKUP_DIR/${DB_NAME}-${STAMP}.dump.gpg"
PARTIAL="$OUT.partial"
trap 'rm -f "$PARTIAL"' EXIT

docker exec "$PG_CONTAINER" pg_dump -U "$DB_USER" -d "$DB_NAME" -Fc \
  | gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-file "$BACKUP_PASS_FILE" \
      --symmetric --cipher-algo AES256 -o "$PARTIAL"
mv "$PARTIAL" "$OUT"
sha256sum "$OUT" >"$OUT.sha256"
echo "backup local: $OUT ($(du -h "$OUT" | cut -f1))"

rclone copy --no-traverse "$OUT" "$RCLONE_REMOTE/"
rclone copy --no-traverse "$OUT.sha256" "$RCLONE_REMOTE/"
# Retenção só sobre os arquivos deste backup: o mesmo remoto pode guardar outras coisas.
rclone delete --min-age "${RETENTION_DAYS}d" --include "${DB_NAME}-*.dump.gpg*" "$RCLONE_REMOTE/"
find "$BACKUP_DIR" -name "${DB_NAME}-*.dump.gpg*" -mtime "+$LOCAL_RETENTION_DAYS" -delete
echo "off-site ok: $RCLONE_REMOTE/$(basename "$OUT")"
