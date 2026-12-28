#!/usr/bin/env bash
# Sobe o servidor HTTP local (/mcp, /oauth/*, /healthz) em primeiro plano, com o .env do app se ele existir.
# Uso: scripts/run-local.sh [--build]
#   --build  recompila dist/app.html antes de subir (sem o arquivo, compila sempre).
# Ctrl-C encerra. Sem .env, valem os padrões de desenvolvimento (127.0.0.1:18492, SQLite em .data).
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# shellcheck source=scripts/_runtime.sh
. "$ROOT/scripts/_runtime.sh"

trap 'echo "run-local.sh: erro na linha $LINENO (saída $?)" >&2' ERR

build=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --build) build=1 ;;
    -h | --help)
      echo "Uso: scripts/run-local.sh [--build]"
      exit 0
      ;;
    *)
      echo "run-local.sh: argumento desconhecido: $1 (use --build)" >&2
      exit 2
      ;;
  esac
  shift
done

resolve_runtime

if [ "$build" -eq 1 ] || [ ! -f dist/app.html ]; then
  "$RUNTIME" --no-warnings src/build-html.ts
fi

if [ -f .env ]; then
  echo "run-local.sh: usando .env" >&2
  exec "$RUNTIME" --no-warnings --env-file=.env src/server.ts --http-only
fi
echo "run-local.sh: sem .env; padrões de desenvolvimento" >&2
exec "$RUNTIME" --no-warnings src/server.ts --http-only
