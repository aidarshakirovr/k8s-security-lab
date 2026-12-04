#!/usr/bin/env bash
# Проверяет, что политики Kyverno сценария N блокируют уязвимый манифест
# и пропускают безопасный (hardened.yaml). CAPTURE=1 сохраняет вывод.
source "$(dirname "$0")/lib.sh"
D="$(scenario_dir "${1:-}")"; NAME="$(basename "$D")"
require_context
cleanup_scenario "$1"
trap 'cleanup_scenario "$1"' EXIT
OUT="$(mktemp)"
rc=0
{
  log "сценарий $NAME: применяю политики"
  for p in "$D"/policy*.yaml; do kubectl apply -f "$p" >/dev/null; done
  wait_policies
  kubectl get validatingpolicy -l "$LAB_LABEL" | cat
  echo
  echo "== Уязвимый манифест должен быть отклонён"
  expect_denied "vulnerable.yaml" kubectl apply -f "$D/vulnerable.yaml"
  echo
  echo "== Безопасный манифест должен пройти"
  expect_allowed "hardened.yaml" kubectl apply -f "$D/hardened.yaml"
  if [ -f "$D/verify-extra.sh" ]; then
    echo
    # shellcheck disable=SC1091
    source "$D/verify-extra.sh"
  fi
} 2>&1 | tee "$OUT"
rc=${PIPESTATUS[0]}
if [ "$rc" -ne 0 ] || grep -q '^FAIL' "$OUT"; then rm -f "$OUT"; fail "проверка сценария $NAME не пройдена"; fi
if [ "${CAPTURE:-0}" = "1" ]; then
  mkdir -p "$D/captured"; sed -E "s#$ROOT/##g; s/\x1b\[[0-9;]*m//g" "$OUT" > "$D/captured/policy-proof.txt"
fi
rm -f "$OUT"
log "сценарий $NAME: политики работают"
