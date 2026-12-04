# Результаты прогона

Окружение: Debian 13, ядро 6.12.113, Docker 26.1.5, kind v0.33.0 (нода `kindest/node` 1.37.0, закреплена по digest, API-сервер слушает 127.0.0.1), Falco 0.45.2 (chart 9.2.2, modern eBPF), Kyverno 1.20.0 (chart 3.10.0), kubectl 1.37.3, Kyverno CLI 1.20.0.

Прогон на чистом кластере: `make down && make up && make capture`, затем `make test`.

| Проверка | Результат |
|---|---|
| `make up` с нуля | успешно, около 75 секунд при прогретых образах |
| Атаки 01-05 без политик | все пять отработали, Falco выдал 7, 14, 6, 8 и 14 алертов. Скрипт падает, если атака не вернула `ATTACK-RESULT: success` или в алертах нет ожидаемых строк из `expected-falco.txt` |
| Политики 01-05 вживую | уязвимые манифесты отклонены Kyverno, безопасные прошли |
| Сценарий 04 | с политикой 04a попытка создать ClusterRoleBinding на cluster-admin отклонена (HTTP 400 от admission), секреты кластера остались недоступны (HTTP 403) |
| `scripts/lint.sh` | yamllint, `bash -n` и `falco -V` без ошибок и без предупреждений (при отсутствии инструментов lint падает, `ALLOW_SKIP=1` пропускает) |
| `scripts/test-policies.sh` | 77 тестов из 77 прошли (10 + 6 + 7 + 24 + 30) |
| `make verify-all` | все пять политик одновременно: hardened-манифесты проходят, vulnerable отклонены (вывод в `docs/captured/verify-all.txt`) |
| Обход exec через `kubectl debug` | без политики debug-контейнер запускается в `lab-prod`; с политиками 01, 03 и 05 отклонён |
| Binding cluster-admin на Group и User | без политики создаётся; с 04a отклонён |
| Относительный запуск из `/dev/shm` | `cd /dev/shm/x; ./busybox` даёт алерт `LAB Execution from writable temp dir in container` |
| Автогенерация Kyverno для Deployment | privileged Deployment отклоняется при `apply` |
| Защита контекста | с чужим контекстом `make attack/verify/clean/verify-all` отказывают до любых изменений |
| Чистка | `make clean` снимает всё по метке и не трогает чужие политики |
| Негативная проверка тестов | при ошибочном ожидании `kyverno test` возвращает код 1; при удалении условия из политики 04a соответствующий тест падает |

Сырые данные по каждому сценарию лежат в `attacks/NN-*/captured/`:
- `attack-output.txt`: вывод команд атаки;
- `falco-alerts.txt`: алерты Falco за время атаки (токены вычищены, в логе `Bearer <TOKEN-REDACTED>`);
- `policy-proof.txt`: вывод `make verify`.

Особенности песочницы, в которой снимались данные (виртуальная машина с урезанным ядром): нет модуля netfilter `statistic`, поэтому CoreDNS в одной реплике. На обычном Linux это ограничение не воспроизводится.
