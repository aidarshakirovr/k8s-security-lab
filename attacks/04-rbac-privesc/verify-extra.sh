# Дополнительная проверка 04: сама атака. Убираем политику 04b (запрет опасных глаголов),
# уязвимая RBAC-конфигурация применяется, и атака упирается в политику 04a.
echo "== Политика 04b снята, опасная RBAC-конфигурация применена. Запускаем атаку: её должна остановить 04a"
kubectl delete -f "$D/policy-clusterrole.yaml" >/dev/null
kubectl delete -f "$D/hardened.yaml" --ignore-not-found >/dev/null 2>&1
kubectl -n lab delete pod ci-runner --ignore-not-found --now >/dev/null 2>&1
sleep 8
kubectl apply -f "$D/vulnerable.yaml" >/dev/null
kubectl -n lab wait --for=condition=Ready pod/ci-runner --timeout=90s >/dev/null
sleep 2
ATTACK_RES="$(bash "$D/attack.sh" 2>&1)"
echo "$ATTACK_RES"
if echo "$ATTACK_RES" | grep -q 'denied the request' && ! kubectl get clusterrolebinding -o name | grep -q ci-runner-pwn; then
  echo "OK: ClusterRoleBinding на cluster-admin не создан, эскалация заблокирована Kyverno"
else
  echo "FAIL: эскалация не заблокирована"
fi
