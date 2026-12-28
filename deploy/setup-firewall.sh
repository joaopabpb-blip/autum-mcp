#!/usr/bin/env bash
# Firewall da VPS (ufw), idempotente: entra só SSH, HTTP e HTTPS; 5432 bloqueada de fora.
# Rodar na VPS como root: sudo deploy/setup-firewall.sh
# Porta do SSH: SSH_PORT, se dada; senão as do sshd efetivo (sshd -T). A porta por onde a sessão atual
# entrou (SSH_CONNECTION) é liberada sempre, para o ufw nunca fechar a conexão em uso.
# Obs.: portas publicadas pelo Docker não passam pelo ufw; por isso o compose só publica 80/443 (Caddy).
set -Eeuo pipefail
IFS=$'\n\t'
trap 'echo "setup-firewall.sh: erro na linha $LINENO (saída $?)" >&2' ERR

if [ "$(id -u)" -ne 0 ]; then
  echo "Rode como root (sudo)." >&2
  exit 1
fi
if ! command -v ufw >/dev/null 2>&1; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ufw
fi

ssh_ports="${SSH_PORT:-}"
if [ -z "$ssh_ports" ]; then
  ssh_ports="$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }' || true)"
fi
# SSH_CONNECTION = "ip_cliente porta_cliente ip_servidor porta_servidor".
if [ -n "${SSH_CONNECTION:-}" ]; then
  ssh_ports="${ssh_ports}"$'\n'"${SSH_CONNECTION##* }"
fi
ssh_ports="$(printf '%s\n' "$ssh_ports" | awk 'NF' | sort -u)"
[ -n "$ssh_ports" ] || ssh_ports=22

# SSH primeiro: liberar antes de ativar evita perder o acesso.
for port in $ssh_ports; do
  ufw allow "${port}/tcp" comment 'ssh'
done
ufw allow 80/tcp comment 'http (Lets Encrypt + redirect)'
ufw allow 443/tcp comment 'https'
ufw allow 443/udp comment 'http3'
ufw deny 5432 comment 'postgres nunca exposto'
ufw default deny incoming
ufw default allow outgoing
ufw --force enable
ufw status verbose
