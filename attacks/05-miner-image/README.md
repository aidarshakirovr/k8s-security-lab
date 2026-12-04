# 05. Майнер-подобный процесс и недоверенный образ

MITRE ATT&CK for Containers: **T1496 Resource Hijacking, T1204.003 User Execution: Malicious Image**

## Уязвимость

Под `miner-sim` с записываемой корневой ФС от root копирует бинарник в `/tmp` и запускает его с аргументами в стиле майнера (`stratum+tcp://...`). Это безопасная имитация: реального майнера и сетевых соединений нет, бинарник это копия busybox.

Манифест: [`vulnerable.yaml`](vulnerable.yaml). Неймспейс: `lab`.

## Атака

Запуск: `make attack N=05` (скрипт [`attack.sh`](attack.sh)).

1. Манифест сам запускает дроппер: `cp /bin/busybox /tmp/.cache/busybox` и `exec` с `stratum+tcp`.
2. Вручную запускается второй бинарник из `/dev/shm`.

Реальный вывод атаки: [`captured/attack-output.txt`](captured/attack-output.txt).

## Что видит Falco

| Правило | Откуда | Что ловит |
|---|---|---|
| `LAB Miner-like command line in container` | `falco/lab-rules.yaml` | `stratum+tcp`, имена xmrig, minerd и т.п. |
| `LAB Execution from writable temp dir in container` | `falco/lab-rules.yaml` | запуск из `/tmp`, `/dev/shm`, `/var/tmp` |
| `Drop and execute new binary in container` | стандартное | бинарник, которого нет в образе |
| `Execution from /dev/shm` | стандартное | запуск из `/dev/shm` |

Реальные алерты, снятые с кластера: [`captured/falco-alerts.txt`](captured/falco-alerts.txt).

## Как это блокирует Kyverno

Две политики:
- `policy.yaml`, `lab-05a-require-hardened-container`: `readOnlyRootFilesystem`, `runAsNonRoot`, `drop: [ALL]`, `allowPrivilegeEscalation: false`. Дроппер не может записать бинарник на диск.
- `policy-registry.yaml`, `lab-05b-trusted-registries-only`: только доверенные реестры и фиксированные теги (без `:latest`).

Безопасный вариант манифеста: [`hardened.yaml`](hardened.yaml).

Доказательство: `make verify N=05` применяет политики, отклоняет уязвимый манифест и пропускает безопасный. Реальный вывод: [`captured/policy-proof.txt`](captured/policy-proof.txt).

## Тесты

`tests/kyverno-test.yaml`: 7 проверок (слабый под, жёсткий под, чужой реестр, короткое имя, образ с digest). Запуск без кластера: `make policy-test`.

## Ограничения

Если дать поду `emptyDir` на `/tmp`, запись снова станет возможной, и тогда остаётся только детект Falco. Образы стоит ещё и подписывать (Kyverno `ImageValidatingPolicy` с cosign), здесь это не реализовано.
