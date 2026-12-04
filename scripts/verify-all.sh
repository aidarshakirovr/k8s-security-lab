#!/usr/bin/env bash
# Все политики всех сценариев включены одновременно: безопасные манифесты всех
# сценариев проходят, уязвимые отклоняются. Проверяет, что политики совместимы друг с другом.
source "$(dirname "$0")/lib.sh"
require_context
for n in $(all_scenarios); do cleanup_scenario "$n"; done
trap 'for n in $(all_scenarios); do cleanup_scenario "$n"; done' EXIT
OUT="$(mktemp)"
{
  log "применяю политики всех сценариев разом"
  for d in "$ROOT"/attacks/*/; do for p in "$d"policy*.yaml; do kubectl apply -f "$p" >/dev/null; done; done
  wait_policies
  kubectl get validatingpolicy -l "$LAB_LABEL" --no-headers | wc -l | xargs echo "политик в кластере:"
  for n in $(all_scenarios); do
    d="$(scenario_dir "$n")"
    echo; echo "== $(basename "$d")"
    expect_allowed "hardened.yaml" kubectl apply -f "$d/hardened.yaml"
    # у hardened и vulnerable одинаковые имена, поэтому безопасную версию убираем перед проверкой уязвимой
    kubectl delete -f "$d/hardened.yaml" --ignore-not-found --now >/dev/null 2>&1
    expect_denied "vulnerable.yaml" kubectl apply -f "$d/vulnerable.yaml"
  done
} 2>&1 | tee "$OUT"
rc=${PIPESTATUS[0]}
if [ "$rc" -ne 0 ] || grep -q '^FAIL' "$OUT"; then rm -f "$OUT"; fail "совместная проверка не пройдена"; fi
if [ "${CAPTURE:-0}" = "1" ]; then
  mkdir -p "$ROOT/docs/captured"; sed -E "s#$ROOT/##g; s/\x1b\[[0-9;]*m//g" "$OUT" > "$ROOT/docs/captured/verify-all.txt"
fi
rm -f "$OUT"
log "все политики совместимы"
