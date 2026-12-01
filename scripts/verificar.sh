#!/usr/bin/env bash
# Verifica o comportamento do laboratório nos dois modos.
# Uso: ./scripts/verificar.sh [CLIENTE] [AUTORIZADOR]
# Exemplo:
#   ./scripts/verificar.sh http://localhost:3000 http://localhost:3002   (modo seguro)
#   ./scripts/verificar.sh http://localhost:3010 http://localhost:3012   (modo vulnerável)

set -euo pipefail

CLIENTE="${1:-http://localhost:3000}"
AUTORIZADOR="${2:-http://localhost:3002}"
JAR=$(mktemp)
trap 'rm -f "$JAR"' EXIT

pass() { echo "  OK   $1"; }
fail() { echo "  FALHA $1"; }

echo "Cliente: $CLIENTE"
echo "Autorizador: $AUTORIZADOR"
echo

echo "1) Fluxo normal (user)"
STATUS=$(curl -s -c "$JAR" -b "$JAR" -L -o /dev/null -w '%{http_code}' "${CLIENTE}/login?user=user")
[ "$STATUS" = "200" ] && pass "login concluído (HTTP $STATUS)" || fail "login retornou $STATUS"

echo "2) RBAC em /api/profile (user)"
STATUS=$(curl -s -b "$JAR" -o /dev/null -w '%{http_code}' "${CLIENTE}/api/profile")
[ "$STATUS" = "200" ] && pass "profile liberado (HTTP 200)" || fail "profile retornou $STATUS"

echo "3) RBAC em /api/admin/audit (user)"
STATUS=$(curl -s -b "$JAR" -o /dev/null -w '%{http_code}' "${CLIENTE}/api/admin/audit")
[ "$STATUS" = "403" ] && pass "audit negado para user (HTTP 403)" || fail "audit retornou $STATUS"

echo "4) redirect_uri não registrada"
STATUS=$(curl -s -o /dev/null -w '%{http_code}' "${AUTORIZADOR}/authorize?response_type=code&client_id=lab-client&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fattacker-sink&scope=openid&state=x&code_challenge=abc&code_challenge_method=S256&login_hint=user")
if [ "$STATUS" = "400" ]; then
  pass "redirect_uri estranha recusada (HTTP 400)"
else
  fail "redirect_uri estranha respondeu $STATUS (esperado 400 no modo seguro)"
fi

echo
echo "Observação: no modo vulnerável os itens 3 e 4 mudam de propósito."
