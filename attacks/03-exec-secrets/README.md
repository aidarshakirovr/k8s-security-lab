# 03. Shell в контейнере и чтение секретов

MITRE ATT&CK for Containers: **T1609 Container Administration Command, T1552.001 Credentials In Files**

## Уязвимость

В неймспейсе `lab-prod` работает под `payments` с секретом, который смонтирован как файл и передан в переменной окружения. Любой, у кого есть право `kubectl exec`, забирает оба.

Манифест: [`vulnerable.yaml`](vulnerable.yaml). Неймспейс: `lab-prod`.

## Атака

Запуск: `make attack N=03` (скрипт [`attack.sh`](attack.sh)).

1. `kubectl exec` запускает shell в продовом контейнере.
2. Чтение `/etc/app-secrets/*` отдаёт пароль БД и ключ API.
3. `/proc/1/environ` отдаёт ключ API из переменной окружения.

Реальный вывод атаки: [`captured/attack-output.txt`](captured/attack-output.txt).

## Что видит Falco

| Правило | Откуда | Что ловит |
|---|---|---|
| `LAB Shell spawned by exec in container` | `falco/lab-rules.yaml` | shell, пришедший через exec |
| `LAB Application secret read in container` | `falco/lab-rules.yaml` | чтение `/etc/app-secrets/*` и `/proc/*/environ` не процессом 1 |

Реальные алерты, снятые с кластера: [`captured/falco-alerts.txt`](captured/falco-alerts.txt).

## Как это блокирует Kyverno

Две политики:
- `policy.yaml`, `lab-03-deny-exec-in-protected-ns`: запрещает `CONNECT` на `pods/exec` и `pods/attach` в неймспейсах с меткой `exec-protected=true`.
- `policy-no-secret-env.yaml`, `lab-03b-no-secrets-in-env`: запрещает секреты в `env` и `envFrom`, чтобы их нельзя было вытащить из `/proc/1/environ`.

Безопасный вариант манифеста: [`hardened.yaml`](hardened.yaml).

Доказательство: `make verify N=03` применяет политики, отклоняет уязвимый манифест и пропускает безопасный. Реальный вывод: [`captured/policy-proof.txt`](captured/policy-proof.txt).

## Тесты

`tests/kyverno-test.yaml` проверяет политику 03b (3 пода). Политику запрета exec Kyverno CLI не вычисляет (подресурс `pods/exec`), поэтому она проверяется вживую в `make verify N=03`. Запуск без кластера: `make policy-test`.

## Ограничения

Запрет exec ломает и легитимную отладку. Для этого нужен break-glass процесс (`kubectl debug` с ephemeral-контейнером по заявке).
