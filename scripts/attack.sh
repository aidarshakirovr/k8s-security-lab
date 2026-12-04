#!/usr/bin/env bash
# Запускает атаку N: применяет уязвимый манифест, выполняет attack.sh и показывает алерты Falco.
# Проверяет, что атака удалась (ATTACK-RESULT: success) и что сработали ожидаемые правила Falco
# из файла expected-falco.txt. В конце убирает уязвимые ресурсы (KEEP=1 оставляет их для разбора).
# CAPTURE=1 сохраняет вывод в attacks/NN-*/captured/.
source "$(dirname "$0")/lib.sh"
D="$(scenario_dir "${1:-}")"; NAME="$(basename "$D")"
require_context
log "сценарий $NAME: чищу прошлый прогон и применяю vulnerable.yaml"
cleanup_scenario "$1"
T0="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
kubectl apply -f "$D/vulnerable.yaml" >/dev/null
wait_pods
sleep 3
log "запускаю атаку"
ATTACK_OUT="$(bash "$D/attack.sh" 2>&1)" || true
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
if [ "${KEEP:-0}" != "1" ]; then cleanup_scenario "$1"; else log "KEEP=1: ресурсы оставлены"; fi

rc=0
echo "$ATTACK_OUT" | grep -q '^ATTACK-RESULT: success' || { echo "FAIL: атака не удалась (нет ATTACK-RESULT: success)"; rc=1; }
if [ -f "$D/expected-falco.txt" ]; then
  while IFS= read -r pat; do
    [ -z "$pat" ] && continue
    echo "$ALERTS" | grep -qF "$pat" && echo "OK: Falco поймал '$pat'" || { echo "FAIL: Falco не показал '$pat'"; rc=1; }
  done < "$D/expected-falco.txt"
fi
[ "$rc" -eq 0 ] || fail "сценарий $NAME: проверка атаки не пройдена"
log "сценарий $NAME: атака удалась, детект сработал"
