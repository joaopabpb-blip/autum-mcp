# Biblioteca para `source` (não é executável): define $RUNTIME, o binário que roda os .ts do projeto.
# Ordem: $AGY_NODE > agy-node do Antigravity no macOS > agy-node no PATH > node 22.18+ (tira os tipos sozinho).
# Compatível com o bash 3.2 do macOS. Usada por scripts/check.sh e scripts/run-local.sh.

resolve_runtime() {
  RUNTIME=''
  if [ -n "${AGY_NODE:-}" ]; then
    if [ ! -x "$AGY_NODE" ]; then
      echo "AGY_NODE não aponta para um executável: $AGY_NODE" >&2
      return 1
    fi
    RUNTIME="$AGY_NODE"
    return 0
  fi

  local mac_default="$HOME/Library/Application Support/Antigravity/bin/agy-node"
  if [ -x "$mac_default" ]; then
    RUNTIME="$mac_default"
    return 0
  fi
  if command -v agy-node >/dev/null 2>&1; then
    RUNTIME="$(command -v agy-node)"
    return 0
  fi

  if command -v node >/dev/null 2>&1; then
    local version major minor
    version="$(node -p 'process.versions.node')"
    major="${version%%.*}"
    minor="${version#*.}"
    minor="${minor%%.*}"
    if [ "$major" -gt 22 ] || { [ "$major" -eq 22 ] && [ "$minor" -ge 18 ]; }; then
      RUNTIME="$(command -v node)"
      return 0
    fi
    echo "node $version não roda .ts direto (precisa de 22.18+): instale agy-node ou defina AGY_NODE." >&2
    return 1
  fi

  echo "Nenhum runtime encontrado: defina AGY_NODE ou instale agy-node (ou node 22.18+)." >&2
  return 1
}
