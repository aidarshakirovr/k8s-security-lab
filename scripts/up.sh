#!/usr/bin/env bash
# Поднимает kind-кластер, Falco (modern eBPF) и Kyverno.
source "$(dirname "$0")/lib.sh"
for c in docker kind kubectl helm; do need "$c"; done
docker info >/dev/null 2>&1 || fail "docker не отвечает (запущен ли демон, есть ли доступ к сокету?)"

if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  log "кластер $CLUSTER уже есть"
else
  log "создаю kind-кластер $CLUSTER"
  kind create cluster --config "$ROOT/setup/kind-config.yaml" --wait 180s
fi
kubectl config use-context "kind-$CLUSTER" >/dev/null

# Одна реплика CoreDNS: экономит память, а на ядрах без модуля netfilter 'statistic'
# kube-proxy не может балансировать между двумя подами и ломает сервисы.
kubectl -n kube-system scale deploy coredns --replicas=1 >/dev/null

helm repo add falcosecurity https://falcosecurity.github.io/charts >/dev/null 2>&1 || true
helm repo add kyverno https://kyverno.github.io/kyverno/ >/dev/null 2>&1 || true
helm repo update >/dev/null

log "ставлю Kyverno (chart $KYVERNO_CHART_VERSION)"
helm upgrade --install kyverno kyverno/kyverno -n kyverno --create-namespace \
  --version "$KYVERNO_CHART_VERSION" -f "$ROOT/setup/kyverno-values.yaml" --wait --timeout 300s >/dev/null

log "ставлю Falco (chart $FALCO_CHART_VERSION, modern eBPF) с кастомными правилами"
helm upgrade --install falco falcosecurity/falco -n falco --create-namespace \
  --version "$FALCO_CHART_VERSION" -f "$ROOT/setup/falco-values.yaml" \
  --set-file 'customRules.lab-rules\.yaml='"$ROOT/falco/lab-rules.yaml" --wait --timeout 300s >/dev/null
# Falco берёт имена подов (k8s.pod.name) только у контейнеров, созданных после его старта.
wait_falco

kubectl apply -f "$ROOT/setup/namespaces.yaml" >/dev/null
log "готово. Дальше: make attack N=01, make verify N=01"
