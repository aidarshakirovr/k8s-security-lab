# 02. Кража токена сервисного аккаунта и вызовы API

MITRE ATT&CK for Containers: **T1552.007 Unsecured Credentials: Container API**

## Уязвимость

Под `webapp` по умолчанию получает токен сервисного аккаунта, а у аккаунта есть право читать секреты своего неймспейса. Если приложение взломали (RCE), токен становится ключом к API кластера.

Манифест: [`vulnerable.yaml`](vulnerable.yaml). Неймспейс: `lab`.

## Атака

Запуск: `make attack N=02` (скрипт [`attack.sh`](attack.sh)).

1. Токен лежит в `/var/run/secrets/kubernetes.io/serviceaccount/token`.
2. С ним `curl` читает секрет `db-credentials` через API и декодирует пароль.
3. Разведка: список подов неймспейса доступен (HTTP 200), `kube-system` нет (HTTP 403).

Реальный вывод атаки: [`captured/attack-output.txt`](captured/attack-output.txt).

## Что видит Falco

| Правило | Откуда | Что ловит |
|---|---|---|
| `LAB Service account token read in container` | `falco/lab-rules.yaml` | чтение файла токена |
| `LAB Container connects to Kubernetes API` | `falco/lab-rules.yaml` | curl, wget, kubectl, python, nc к API-серверу |
| `Contact K8S API Server From Container` | стандартное | обращение к API из контейнера (в выводе: Unexpected connection to K8s API Server) |

Реальные алерты, снятые с кластера: [`captured/falco-alerts.txt`](captured/falco-alerts.txt).

## Как это блокирует Kyverno

`policy.yaml`, `lab-02-require-no-automount-sa-token`: под обязан иметь `automountServiceAccountToken: false`, а projected-том с `serviceAccountToken` запрещён (иначе токен можно вернуть в обход). Осознанное исключение: метка `lab/allow-sa-token=true`, которая видна в ревью.

Безопасный вариант манифеста: [`hardened.yaml`](hardened.yaml).

Доказательство: `make verify N=02` применяет политики, отклоняет уязвимый манифест и пропускает безопасный. Реальный вывод: [`captured/policy-proof.txt`](captured/policy-proof.txt).

## Тесты

`tests/kyverno-test.yaml`: 4 плохих пода (токен по умолчанию, `automountServiceAccountToken: true`, projected-том при `false`, метка со значением `false`) и 2 безопасных. Projected-обход проверяется и вживую в `make verify N=02`. Запуск без кластера: `make policy-test`.

## Ограничения

Политика не лечит уже выданные токены и не заменяет минимальные права (RBAC). Роль `webapp-reader` в уязвимом манифесте нарочно слишком широкая. Метку-исключение ставит автор пода, поэтому политика защищает от ошибок и от атакующего внутри пода, но не от того, кто сам умеет создавать поды. Чтение секретов и обращения к API видны только как соединение из контейнера; точная детекция вызовов API (кто, какой ресурс) это аудит Kubernetes и плагин `k8saudit`, в лабе его нет.
