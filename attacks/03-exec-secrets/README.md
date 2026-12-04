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
| `LAB Shell spawned in container` | `falco/lab-rules.yaml` | shell не как процесс 1 |
| `LAB Application secret read in container` | `falco/lab-rules.yaml` | чтение `/etc/app-secrets/*` и `/proc/*/environ` не процессом 1 |

Реальные алерты, снятые с кластера: [`captured/falco-alerts.txt`](captured/falco-alerts.txt).

## Как это блокирует Kyverno

Две политики:
- `policy.yaml`, `lab-03-deny-exec-in-protected-ns`: запрещает `CONNECT` на `pods/exec` и `pods/attach` и изменение `pods/ephemeralcontainers` (то есть `kubectl debug`) в неймспейсах с меткой `exec-protected=true`. Без последнего `kubectl debug` обходил бы запрет exec: проверено вживую, без политики debug-контейнер запускается рядом с процессом `payments`.
- `policy-no-secret-env.yaml`, `lab-03b-no-secrets-in-env`: запрещает секреты в `env` и `envFrom`, чтобы их нельзя было вытащить из `/proc/1/environ`.

Безопасный вариант манифеста: [`hardened.yaml`](hardened.yaml).

Доказательство: `make verify N=03` применяет политики, отклоняет уязвимый манифест и пропускает безопасный. Реальный вывод: [`captured/policy-proof.txt`](captured/policy-proof.txt).

## Тесты

`tests/kyverno-test.yaml` проверяет политику 03b (5 плохих и 2 безопасных пода: `env`, `envFrom`, init и ephemeral-контейнеры). Политику 03 Kyverno CLI не вычисляет (подресурсы `pods/exec` и `pods/ephemeralcontainers`), поэтому она проверяется только вживую в `make verify N=03`: exec и `kubectl debug` в `lab-prod` отклонены, exec в `lab` разрешён. Запуск без кластера: `make policy-test`.

## Ограничения

Запрет exec и debug ломает и легитимную отладку, поэтому нужен break-glass процесс (например, временно снять метку `exec-protected` с неймспейса по заявке). Детект в Falco это эвристика по системным вызовам: правило `LAB Shell spawned in container` не отличает `kubectl exec` от любого скрипта, запускающего `sh -c`, и не видит `kubectl exec -- cat ...` (не shell). Точная детекция `pods/exec` и чтения секретов через API это аудит Kubernetes и плагин `k8saudit` (поле `ka.target.subresource`), в лабе его нет.
