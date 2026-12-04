# 04. Повышение привилегий через ошибку в RBAC

MITRE ATT&CK for Containers: **T1098.006 Account Manipulation: Additional Container Cluster Roles**

## Уязвимость

CI-аккаунту `ci-runner` выдали право создавать `ClusterRoleBinding` и глагол `bind` на `clusterroles`. Это прямой путь до `cluster-admin`.

Манифест: [`vulnerable.yaml`](vulnerable.yaml). Неймспейс: `lab`.

## Атака

Запуск: `make attack N=04` (скрипт [`attack.sh`](attack.sh)).

1. С токеном `ci-runner` секреты кластера недоступны (HTTP 403).
2. `POST /apis/rbac.authorization.k8s.io/v1/clusterrolebindings` привязывает `cluster-admin` к самому аккаунту.
3. Теперь `GET /api/v1/secrets` отдаёт секреты всех неймспейсов (HTTP 200).

Реальный вывод атаки: [`captured/attack-output.txt`](captured/attack-output.txt).

## Что видит Falco

| Правило | Откуда | Что ловит |
|---|---|---|
| `LAB Service account token read in container` | `falco/lab-rules.yaml` | чтение токена |
| `LAB Container connects to Kubernetes API` | `falco/lab-rules.yaml` | вызовы API из контейнера |

Важное ограничение: сама смена RBAC в syscall-трафике не видна (TLS). Для детекта `ClusterRoleBinding` на `cluster-admin` нужны аудит-логи Kubernetes и плагин `k8saudit` для Falco. Это следующий шаг, в лабе его нет.

Реальные алерты, снятые с кластера: [`captured/falco-alerts.txt`](captured/falco-alerts.txt).

## Как это блокирует Kyverno

Две политики:
- `policy.yaml`, `lab-04a-deny-cluster-admin-to-sa`: запрещает привязывать `cluster-admin` к ServiceAccount (`ClusterRoleBinding` и `RoleBinding`). Останавливает саму атаку.
- `policy-clusterrole.yaml`, `lab-04b-no-privesc-verbs-in-clusterrole`: запрещает в `ClusterRole` глаголы `bind`, `escalate`, `impersonate` и `*`. Останавливает ошибочную конфигурацию (системные роли исключены).

Безопасный вариант манифеста: [`hardened.yaml`](hardened.yaml).

Доказательство: `make verify N=04` применяет политики, отклоняет уязвимый манифест и пропускает безопасный. Реальный вывод: [`captured/policy-proof.txt`](captured/policy-proof.txt).

## Тесты

`tests/kyverno-test.yaml`: 6 проверок (опасные и безопасные binding и роли). Запуск без кластера: `make policy-test`.

## Ограничения

Политики блокируют только известные пути эскалации. RBAC всё равно нужно ревьюить, например, `kubectl auth can-i --list` и инструменты вроде `rbac-tool`.
