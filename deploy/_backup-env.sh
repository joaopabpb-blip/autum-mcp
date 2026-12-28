# Biblioteca de backup-pg.sh e restore-check.sh (carregada com source; herda set/trap de quem chama).
# Dona única de onde ficam config, passphrase e cópias locais do backup, e da checagem antes de usá-las:
# os dois scripts rodam como root, então config e passphrase têm de ser do root com chmod 600 ANTES do source.
BACKUP_CONF="${BACKUP_CONF:-/etc/autum/backup.env}"
BACKUP_PASS_FILE="${BACKUP_PASS_FILE:-/etc/autum/backup.pass}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/autum}"
DB_NAME="${DB_NAME:-autum_mcp}"

load_backup_conf() {
  local f
  for f in "$BACKUP_CONF" "$BACKUP_PASS_FILE"; do
    if [ ! -f "$f" ]; then
      echo "Falta $f (deploy/RUNBOOK_HOSTINGER.md, passo 4)." >&2
      return 1
    fi
    if [ "$(stat -c '%U %a' "$f")" != 'root 600' ]; then
      echo "$f precisa ser do root com chmod 600 (hoje: $(stat -c '%U %a' "$f"))." >&2
      return 1
    fi
  done
  # shellcheck source=/dev/null
  . "$BACKUP_CONF"
  RETENTION_DAYS="${RETENTION_DAYS:-30}"
  LOCAL_RETENTION_DAYS="${LOCAL_RETENTION_DAYS:-7}"
}
