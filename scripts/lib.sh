#!/usr/bin/env bash
# Общие функции для скриптов лабы.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLUSTER="${CLUSTER:-k8s-sec-lab}"
FALCO_CHART_VERSION="${FALCO_CHART_VERSION:-9.2.2}"
KYVERNO_CHART_VERSION="${KYVERNO_CHART_VERSION:-3.10.0}"

log()  { printf '\033[1;34m[lab]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[lab] %s\033[0m\n' "$*" >&2; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || fail "не найден '$1' (см. раздел 'Требования' в README)"; }

# Защита от чужого кластера: все изменяющие скрипты работают только с контекстом kind-$CLUSTER.
require_context() {
  need kubectl
  local cur
  cur="$(kubectl config current-context 2>/dev/null || true)"
  [ "$cur" = "kind-$CLUSTER" ] || fail "текущий контекст kubectl '$cur', ожидался 'kind-$CLUSTER'. Ничего не изменено. Переключитесь: kubectl config use-context kind-$CLUSTER"
  kubectl cluster-info >/dev/null 2>&1 || fail "кластер kind-$CLUSTER не отвечает (make up?)"
}

# Все политики лабы несут эту метку, по ней их и удаляем (чужие политики не трогаем).
LAB_LABEL="app.kubernetes.io/part-of=k8s-security-lab"
delete_lab_policies() { kubectl delete validatingpolicy -l "$LAB_LABEL" --ignore-not-found >/dev/null 2>&1 || true; }

# scenario_dir 03 -> /path/attacks/03-exec-secrets
scenario_dir() {
  local n="${1:?номер сценария, например 01}"
  n="$(printf '%02d' "$((10#$n))")"
  local d
  d="$(ls -d "$ROOT"/attacks/"$n"-* 2>/dev/null | head -1)"
  [ -n "$d" ] || fail "сценарий $n не найден"
  echo "$d"
}

all_scenarios() { ls -d "$ROOT"/attacks/[0-9][0-9]-* | xargs -n1 basename | cut -c1-2; }

# Falco сообщает Ready раньше, чем открывает eBPF-движок.
wait_falco() {
  kubectl -n falco rollout status ds/falco --timeout=300s >/dev/null
  for _ in $(seq 1 30); do
    kubectl -n falco logs ds/falco 2>/dev/null | grep -q "Opening 'syscall' source" && break
    sleep 2
  done
  sleep 10
}

wait_policies() {
  # ждём, пока все ValidatingPolicy станут Ready
  for _ in $(seq 1 30); do
    if [ "$(kubectl get validatingpolicy --no-headers 2>/dev/null | grep -vc ' true' || true)" = "0" ]; then break; fi
    sleep 2
  done
  sleep 8   # webhook Kyverno обновляется с небольшой задержкой
}

wait_pods() {
  for ns in lab lab-prod; do
    kubectl -n "$ns" wait --for=condition=Ready pod --all --timeout=120s >/dev/null 2>&1 || true
  done
}

# Алерты Falco с момента $1 (UTC, RFC3339) по неймспейсам lab и lab-prod.
falco_alerts_since() {
  kubectl -n falco logs ds/falco --since-time="$1" 2>/dev/null \
    | grep -E '^[0-9:.]+: (Notice|Warning|Error|Critical|Alert|Emergency)' \
    | grep -E 'ns=lab|k8s_ns_name=lab' \
    | sed -E 's/\) container_id=.*$/)/; s/ (gparent|ggparent|gggparent)=<NA>//g; s/ proc_exe_ino_[a-z_]+=[0-9]+//g; s/ container_start_ts=[0-9]+//; s/ proc_exe_ino_[a-z_]+//g' \
    | sed -E 's/Bearer [A-Za-z0-9_.-]+/Bearer <TOKEN-REDACTED>/g' \
    | cut -c1-420
}

# expect_denied "описание" команда...  : команда обязана упасть с отказом Kyverno
expect_denied() {
  local what="$1"; shift
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  echo "+ $*"
  echo "$out" | sed -E 's/^(Error from server[^:]*: )?error when [a-z]+ "[^"]*": //'
  if [ "$rc" -ne 0 ] && echo "$out" | grep -q "denied the request"; then
    echo "OK: заблокировано Kyverno ($what)"
  else
    echo "FAIL: ожидали отказ Kyverno ($what), получили rc=$rc"; return 1
  fi
}

# expect_allowed "описание" команда...
expect_allowed() {
  local what="$1"; shift
  echo "+ $*"
  if "$@" 2>&1; then echo "OK: разрешено ($what)"; else echo "FAIL: ожидали успех ($what)"; return 1; fi
}

cleanup_scenario() {
  local d; d="$(scenario_dir "$1")"
  delete_lab_policies
  [ -x "$d/cleanup.sh" ] && "$d/cleanup.sh" >/dev/null 2>&1 || true
  for f in hardened.yaml vulnerable.yaml; do
    [ -f "$d/$f" ] && kubectl delete -f "$d/$f" --ignore-not-found --now >/dev/null 2>&1 || true
  done
}
