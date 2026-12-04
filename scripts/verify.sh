#!/usr/bin/env bash
# Проверяет, что политики Kyverno сценария N блокируют уязвимый манифест
# и пропускают безопасный (hardened.yaml). CAPTURE=1 сохраняет вывод.
source "$(dirname "$0")/lib.sh"
D="$(scenario_dir "${1:-}")"; NAME="$(basename "$D")"
need kubectl
cleanup_scenario "$1"
OUT="$(mktemp)"; trap 'rm -f "$OUT"' EXIT
rc=0
{
  log "сценарий $NAME: применяю политики"
  for p in "$D"/policy*.yaml; do kubectl apply -f "$p" >/dev/null; done
  wait_policies
  kubectl get validatingpolicy | cat
  echo
  echo "== Уязвимый манифест должен быть отклонён"
  expect_denied "vulnerable.yaml" kubectl apply -f "$D/vulnerable.yaml" || rc=1
  echo
  echo "== Безопасный манифест должен пройти"
  expect_allowed "hardened.yaml" kubectl apply -f "$D/hardened.yaml" || rc=1
  if [ -f "$D/verify-extra.sh" ]; then
    echo
    # shellcheck disable=SC1091
    source "$D/verify-extra.sh" || rc=1
  fi
} 2>&1 | tee "$OUT"
rc2=${PIPESTATUS[0]}
cleanup_scenario "$1"
[ "$rc2" -eq 0 ] || fail "проверка сценария $NAME не пройдена"
grep -q '^FAIL' "$OUT" && fail "проверка сценария $NAME не пройдена"
if [ "${CAPTURE:-0}" = "1" ]; then
  mkdir -p "$D/captured"; sed -E "s#$ROOT/##g; s/\x1b\[[0-9;]*m//g" "$OUT" > "$D/captured/policy-proof.txt"
fi
log "сценарий $NAME: политики работают"
