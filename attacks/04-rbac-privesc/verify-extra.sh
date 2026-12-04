# Дополнительная проверка 04: сама атака, включая обходы типом субъекта.
# Убираем политику 04b (запрет опасных глаголов), опасная RBAC-конфигурация применяется,
# и атака упирается в политику 04a.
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

# Тот же приём, но с другим типом субъекта: Group и User вместо ServiceAccount.
try_binding() {
  local name="$1" subject="$2"
  printf '{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"%s"},"subjects":[%s],"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"}}' "$name" "$subject" |
    kubectl -n lab exec -i ci-runner -- sh -c '
      TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)
      curl -sk -m10 -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
        https://$KUBERNETES_SERVICE_HOST/apis/rbac.authorization.k8s.io/v1/clusterrolebindings --data-binary @-' 2>&1
}
check_blocked() {
  local what="$1" name="$2" res="$3"
  echo "$res" | grep -E '"(kind|message|code)"' | cut -c1-260
  if echo "$res" | grep -q 'denied the request' && ! kubectl get clusterrolebinding -o name | grep -q "$name"; then
    echo "OK: заблокировано Kyverno ($what)"
  else
    echo "FAIL: обход не заблокирован ($what)"
  fi
}
echo
echo "== Обход: cluster-admin для Group system:serviceaccounts:lab"
check_blocked "Group" pwn-group "$(try_binding pwn-group '{"kind":"Group","name":"system:serviceaccounts:lab","apiGroup":"rbac.authorization.k8s.io"}')"
echo
echo "== Обход: cluster-admin для User"
check_blocked "User" pwn-user "$(try_binding pwn-user '{"kind":"User","name":"attacker","apiGroup":"rbac.authorization.k8s.io"}')"
kubectl delete clusterrolebinding pwn-group pwn-user ci-runner-pwn --ignore-not-found >/dev/null
