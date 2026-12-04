# 01. Побег из privileged-пода через hostPath

MITRE ATT&CK for Containers: **T1611 Escape to Host**

## Уязвимость

Под `debug-tools` запущен с `privileged: true`, `hostPID: true` и `hostPath: /` на корень ноды. Такие поды остаются после отладки и дают root на ноде любому, кто получил в них exec.

Манифест: [`vulnerable.yaml`](vulnerable.yaml). Неймспейс: `lab`.

## Атака

Запуск: `make attack N=01` (скрипт [`attack.sh`](attack.sh)).

1. `ps` показывает процессы ноды (hostPID).
2. `chroot /host` открывает корень ноды: читаем `/etc/shadow`.
3. Запись файла в `/host/tmp/lab01-pwned` создаёт его на самой ноде.
4. `nsenter -t 1 -m -u -i -n -p` входит во все пространства имён PID 1 ноды.

Реальный вывод атаки: [`captured/attack-output.txt`](captured/attack-output.txt).

## Что видит Falco

| Правило | Откуда | Что ловит |
|---|---|---|
| `LAB Host escape tooling in container` | `falco/lab-rules.yaml` | `chroot` и `nsenter` в контейнере |
| `LAB Write to host filesystem mounted into container` | `falco/lab-rules.yaml` | запись в `/host/...` |
| `Read sensitive file untrusted` | стандартное | чтение `/etc/shadow` |
| `LAB Shell spawned in container` | `falco/lab-rules.yaml` | shell не как процесс 1 (эвристика, см. ограничения) |

Реальные алерты, снятые с кластера: [`captured/falco-alerts.txt`](captured/falco-alerts.txt).

## Как это блокирует Kyverno

`policy.yaml`, `lab-01-disallow-privileged-hostpath`: запрещает `privileged`, тома `hostPath`, `hostPID`, `hostIPC`, `hostNetwork`. Проверяются контейнеры, init и ephemeral-контейнеры; политика привязана к `pods` и к подресурсу `pods/ephemeralcontainers`, поэтому `kubectl debug --profile=sysadmin` (privileged ephemeral-контейнер) тоже отклоняется. Через автогенерацию Kyverno она действует и на Deployment и другие контроллеры.

Безопасный вариант манифеста: [`hardened.yaml`](hardened.yaml).

Доказательство: `make verify N=01` применяет политики, отклоняет уязвимый манифест и пропускает безопасный. Реальный вывод: [`captured/policy-proof.txt`](captured/policy-proof.txt).

## Тесты

`tests/kyverno-test.yaml`: по одному плохому поду на каждую проверку (privileged в обычном, init и ephemeral-контейнере, hostPath, hostPID, hostIPC, hostNetwork) и два безопасных. Живые проверки в `make verify N=01`: `kubectl debug --profile=sysadmin` отклонён, privileged-Deployment отклонён, под с hostPID вне `lab=true` не затронут. Запуск без кластера: `make policy-test`.

## Ограничения

Политика включена только в неймспейсах с меткой `lab=true` (проверено вживую: под с hostPID в `default` создаётся). В реальном кластере системные namespace исключают и делают явные `PolicyException`. Под `debug-tools` из `hardened.yaml` проходит все политики лабы разом (`make verify-all`).
