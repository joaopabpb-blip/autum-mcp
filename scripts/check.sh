#!/usr/bin/env bash
# Suíte do oauth-pg-mcp-app: build do painel e depois cada src/test-*.ts, um por vez.
# Em sequência de propósito: no Mac de 4 GB, os testes que sobem servidor estouram o timeout de 8 s em paralelo.
# Uso: scripts/check.sh [trecho-do-nome ...]    ex.: scripts/check.sh e2e auth
# Sai com 0 só se o build e todos os testes escolhidos passarem. Um log por etapa em $CHECK_LOG_DIR
# (padrão: uma pasta temporária nova). Testes que sobem servidor precisam de porta local: rode fora de sandbox.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# shellcheck source=scripts/_runtime.sh
. "$ROOT/scripts/_runtime.sh"

trap 'echo "check.sh: erro inesperado na linha $LINENO (saída $?)" >&2' ERR
trap 'echo "check.sh: interrompido" >&2; exit 130' INT TERM

resolve_runtime

LOG_DIR="${CHECK_LOG_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/oauth-pg-check.XXXXXX")}"
mkdir -p "$LOG_DIR"
FILTERS="${*:-}"

# Roda uma etapa com a saída no log dela; imprime ok/FALHOU, a duração e, se falhar, o fim do log.
run_step() {
  local name="$1"
  shift
  local log="$LOG_DIR/$name.log"
  local start status
  start=$(date +%s)
  if "$@" >"$log" 2>&1; then status=0; else status=$?; fi
  if [ "$status" -eq 0 ]; then
    printf '  ok      %-28s %4ss\n' "$name" "$(($(date +%s) - start))"
  else
    printf '  FALHOU  %-28s %4ss  (saída %s, log: %s)\n' "$name" "$(($(date +%s) - start))" "$status" "$log"
    tail -n 25 "$log" | sed 's/^/          | /'
  fi
  return "$status"
}

selected() {
  local name="$1" filter
  [ -z "$FILTERS" ] && return 0
  for filter in $FILTERS; do
    case "$name" in *"$filter"*) return 0 ;; esac
  done
  return 1
}

echo "check.sh: runtime $RUNTIME ($("$RUNTIME" --version 2>/dev/null || echo '?'))"
echo "check.sh: logs em $LOG_DIR"

if ! run_step build "$RUNTIME" --no-warnings src/build-html.ts; then
  echo "check.sh: build do painel falhou; testes não rodaram." >&2
  exit 1
fi

total=0
failed=0
failed_names=''
for test_file in src/test-*.ts; do
  name="$(basename "$test_file" .ts)"
  selected "$name" || continue
  total=$((total + 1))
  if ! run_step "$name" "$RUNTIME" --no-warnings "$test_file"; then
    failed=$((failed + 1))
    failed_names="$failed_names $name"
  fi
done

if [ "$total" -eq 0 ]; then
  echo "check.sh: nenhum teste corresponde a: $FILTERS" >&2
  exit 2
fi

echo "check.sh: $((total - failed))/$total testes passaram (build ok)."
if [ "$failed" -gt 0 ]; then
  echo "check.sh: falharam:$failed_names" >&2
  exit 1
fi
