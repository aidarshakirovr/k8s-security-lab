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
| `LAB Container connects to Kubernetes API` | `falco/lab-rules.yaml` | любые вызовы API из контейнеров лабы |

Важное ограничение: сама смена RBAC в syscall-трафике не видна (TLS). Для детекта `ClusterRoleBinding` на `cluster-admin` нужны аудит-логи Kubernetes и плагин `k8saudit` для Falco. Это следующий шаг, в лабе его нет.

Реальные алерты, снятые с кластера: [`captured/falco-alerts.txt`](captured/falco-alerts.txt).

## Как это блокирует Kyverno

Две политики:
- `policy.yaml`, `lab-04a-deny-cluster-admin-to-sa`: `cluster-admin` можно привязать только к группам из allowlist (`platform-admins`, `system:masters`), а не к ServiceAccount, User или другой группе; широкие группы (`system:authenticated`, `system:unauthenticated`, `system:serviceaccounts*`) нельзя привязывать ни к чему, кроме ролей `system:*`. Проверяются `ClusterRoleBinding` и `RoleBinding`. Останавливает саму атаку, в том числе вариант с `kind: Group` и `kind: User` (проверено вживую: без политики такой binding создаётся).
- `policy-clusterrole.yaml`, `lab-04b-no-privesc-verbs-in-clusterrole`: запрещает в `ClusterRole` и `Role` глаголы `bind`, `escalate`, `impersonate` и `*`, а также `*` в ресурсах. Останавливает ошибочную конфигурацию. Системные роли исключены по имени (`system:`, `kyverno*`, `admin`, `edit`, `view`, `cluster-admin`), это обходится именованием роли.

Область действия: обе политики кластерные (ClusterRole и ClusterRoleBinding не принадлежат неймспейсу), они не ограничены меткой `lab=true`. Поэтому они существуют в кластере только на время `make verify N=04` и `make verify-all`, а `make clean` и скрипты их снимают. Постоянно держать их в кластере с чужими Helm-чартами не стоит: чарт с `*` в verbs будет отклонён.

Безопасный вариант манифеста: [`hardened.yaml`](hardened.yaml).

Доказательство: `make verify N=04` применяет политики, отклоняет уязвимый манифест и пропускает безопасный. Реальный вывод: [`captured/policy-proof.txt`](captured/policy-proof.txt).

## Тесты

`tests/kyverno-test.yaml`: 24 проверки. Плохие binding: ServiceAccount, Group `system:serviceaccounts:lab`, User, User с именем как у разрешённой группы, смешанный список субъектов, RoleBinding, широкие группы на `edit` и `view`. Плохие роли: `bind`, `escalate`, `impersonate`, `*` в verbs, `*` в resources, `Role` с `escalate` и `*`. Безопасные binding и роли, плюс системная роль, пропускаемая по имени (результат `skip`). Запуск без кластера: `make policy-test`.

## Ограничения

Политики блокируют только известные пути эскалации: `cluster-admin` и широкие группы. Другую роль с эквивалентными правами (например, свой `ClusterRole` со звёздочками) 04a не заметит, её ловит только 04b. RBAC всё равно нужно ревьюить, например, `kubectl auth can-i --list` и инструменты вроде `rbac-tool`.
