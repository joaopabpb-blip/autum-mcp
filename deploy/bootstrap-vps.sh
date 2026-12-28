#!/usr/bin/env bash
# Preparação única da VPS (Ubuntu 24.04), idempotente. Rodar como root, depois de entrar por chave SSH:
#   scp deploy/bootstrap-vps.sh deploy/setup-firewall.sh root@IP:/root/ && ssh root@IP 'bash /root/bootstrap-vps.sh'
# Faz: usuário `deploy` (sudo + docker) com a mesma chave do root, Docker + Compose, gpg/rclone/cron,
# firewall (setup-firewall.sh), pastas /opt/autum-mcp e /etc/autum, e por último desliga login SSH por senha.
set -Eeuo pipefail
IFS=$'\n\t'
trap 'echo "bootstrap-vps.sh: erro na linha $LINENO (saída $?)" >&2' ERR

DEPLOY_USER="${DEPLOY_USER:-deploy}"
APP_ROOT="${APP_ROOT:-/opt/autum-mcp}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "Rode como root." >&2
  exit 1
fi
if [ ! -s /root/.ssh/authorized_keys ]; then
  echo "Sem /root/.ssh/authorized_keys: cadastre a chave SSH no painel antes (senão o login por senha seria a única porta)." >&2
  exit 1
fi

echo "== pacotes"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ca-certificates curl gnupg rclone cron ufw
if ! command -v docker >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io docker-compose-v2
fi
systemctl enable --now docker cron
docker compose version

echo "== usuário $DEPLOY_USER"
if ! id "$DEPLOY_USER" >/dev/null 2>&1; then
  adduser --disabled-password --gecos '' "$DEPLOY_USER"
fi
usermod -aG sudo,docker "$DEPLOY_USER"
install -d -m 700 -o "$DEPLOY_USER" -g "$DEPLOY_USER" "/home/$DEPLOY_USER/.ssh"
install -m 600 -o "$DEPLOY_USER" -g "$DEPLOY_USER" /root/.ssh/authorized_keys "/home/$DEPLOY_USER/.ssh/authorized_keys"
# sudo sem senha só para este usuário (ele não tem senha: o acesso é só por chave).
# Validado com visudo ANTES de entrar em sudoers.d: um arquivo inválido ali quebra o sudo de todos.
sudoers_tmp="$(mktemp)"
printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$DEPLOY_USER" >"$sudoers_tmp"
visudo -cf "$sudoers_tmp"
install -m 440 -o root -g root "$sudoers_tmp" "/etc/sudoers.d/90-$DEPLOY_USER"
rm -f "$sudoers_tmp"

echo "== pastas"
install -d -m 750 -o "$DEPLOY_USER" -g "$DEPLOY_USER" "$APP_ROOT" "$APP_ROOT/releases" "$APP_ROOT/shared"
install -d -m 700 -o root -g root /etc/autum /var/backups/autum

echo "== firewall"
bash "$HERE/setup-firewall.sh"

echo "== SSH só por chave"
# O sshd fica com o PRIMEIRO valor lido de cada opção, e sshd_config.d entra em ordem alfabética:
# o prefixo 00- vence o 50-cloud-init.conf das imagens Ubuntu, que pode trazer PasswordAuthentication yes.
cat >/etc/ssh/sshd_config.d/00-autum-hardening.conf <<'CONF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
CONF
sshd -t
# Confere a configuração efetiva, não só o arquivo: se outra fonte ainda liberar senha, para antes do reload.
sshd_effective="$(sshd -T)"
for want in 'passwordauthentication no' 'kbdinteractiveauthentication no'; do
  if ! grep -qx "$want" <<<"$sshd_effective"; then
    echo "sshd efetivo sem '$want'. Onde a opção ainda aparece:" >&2
    grep -rniE '^[[:space:]]*(PasswordAuthentication|KbdInteractiveAuthentication)[[:space:]]' \
      /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ >&2 || true
    exit 1
  fi
done
systemctl reload ssh || systemctl reload sshd

echo "bootstrap ok. Próximo passo (no Mac): deploy/migrate-to-vps.sh ${DEPLOY_USER}@<IP>"
