#!/usr/bin/env bash
# Запускает атаку N: применяет уязвимый манифест, выполняет attack.sh и показывает алерты Falco.
# CAPTURE=1 сохраняет вывод в attacks/NN-*/captured/.
source "$(dirname "$0")/lib.sh"
D="$(scenario_dir "${1:-}")"; NAME="$(basename "$D")"
need kubectl
log "сценарий $NAME: чищу прошлый прогон и применяю vulnerable.yaml"
cleanup_scenario "$1"
T0="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
kubectl apply -f "$D/vulnerable.yaml" >/dev/null
wait_pods
sleep 3
log "запускаю атаку"
ATTACK_OUT="$(bash "$D/attack.sh" 2>&1 || true)"
echo "$ATTACK_OUT"
sleep 6
ALERTS="$(falco_alerts_since "$T0")"
echo; log "алерты Falco:"; echo "$ALERTS"
if [ "${CAPTURE:-0}" = "1" ]; then
  mkdir -p "$D/captured"
  echo "$ATTACK_OUT" > "$D/captured/attack-output.txt"
  echo "$ALERTS" > "$D/captured/falco-alerts.txt"
  log "сохранено в $D/captured/"
fi
[ -x "$D/cleanup.sh" ] && "$D/cleanup.sh" >/dev/null 2>&1 || true
[ -n "$ALERTS" ] || fail "Falco не показал ни одного алерта (проверьте make status)"
