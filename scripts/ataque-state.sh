#!/usr/bin/env bash
# Demonstra a falha de state ausente no /callback.
# No modo vulnerável o callback sem state é aceito; no modo seguro é recusado com 400.
# Uso: ./scripts/ataque-state.sh [CLIENTE] [AUTORIZADOR] [USER]

set -euo pipefail

CLIENTE="${1:-http://localhost:3010}"
AUTORIZADOR="${2:-http://localhost:3012}"
USUARIO="${3:-user}"

JAR=$(mktemp)
trap 'rm -f "$JAR"' EXIT

echo "[1] Inicia o login e captura a URL de callback:"
AUTH=$(curl -s -c "$JAR" -b "$JAR" -D - -o /dev/null "${CLIENTE}/login?user=${USUARIO}" | grep -i '^location:' | tr -d '\r' | sed 's/^[Ll]ocation: //')
echo "    authorize: ${AUTH:0:100}..."
CALLBACK=$(curl -s -c "$JAR" -b "$JAR" -D - -o /dev/null "$AUTH" | grep -i '^location:' | tr -d '\r' | sed 's/^[Ll]ocation: //')
echo "    callback:  ${CALLBACK:0:100}..."
echo

CODE=$(echo "$CALLBACK" | sed 's/.*code=\([^&]*\).*/\1/')
echo "[2] Repete o callback sem o parâmetro state:"
STATUS=$(curl -s -b "$JAR" -o /tmp/state-test.html -w '%{http_code}' "${CLIENTE}/callback?code=${CODE}")
echo "    HTTP ${STATUS}"
if [ "$STATUS" = "302" ]; then
  echo "    RESULTADO: login concluído sem state (vulnerável)."
else
  echo "    RESULTADO: callback recusado (proteção ativa)."
  grep -o 'State inválido' /tmp/state-test.html | head -1 | sed 's/^/    /'
fi
