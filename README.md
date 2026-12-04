# k8s-security-lab

[![CI](https://github.com/aidarshakirovr/k8s-security-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/aidarshakirovr/k8s-security-lab/actions/workflows/ci.yml)

Лаборатория по безопасности Kubernetes на одном ноутбуке: пять реальных атак на кластер, для каждой видно, **как это ловит Falco** и **как это блокирует Kyverno**.

> **Только для изолированной лабы.** Запускайте на отдельной машине или в виртуальной машине, где kind можно создать и снести. Не запускайте на общем Docker-хосте и никогда против реального кластера: сценарии создают privileged-поды и повышают права. Ноды kind это privileged-контейнеры, поэтому граница «нода и хост» слабее, чем на реальном железе. Скрипты отказываются работать, если текущий контекст kubectl не `kind-k8s-sec-lab`.

Цель проекта: пройти полный цикл «атака, детект, предотвращение» руками и оставить всё воспроизводимым. Каждый сценарий это уязвимый манифест, команды атаки, настоящие алерты Falco, политика Kyverno и доказательство, что она работает.

## Архитектура

```mermaid
flowchart LR
    A[Атакующий<br/>kubectl exec / украденный токен] -->|команды атаки| P[Уязвимый под<br/>namespace lab, lab-prod]
    P -->|syscalls| F[Falco<br/>modern eBPF + правила лабы]
    F -->|алерты| L[(логи Falco)]
    U[kubectl apply] -->|admission| K[Kyverno<br/>ValidatingPolicy]
    K -->|Deny или Allow| API[API-сервер kind]
    API --> P
    subgraph kind-кластер в Docker
      API
      P
      F
      K
    end
```

- **kind**: кластер из одной ноды в Docker.
- **Falco** (Helm, драйвер modern eBPF): смотрит на системные вызовы всех контейнеров. Стандартные правила плюс свои в [`falco/lab-rules.yaml`](falco/lab-rules.yaml).
- **Kyverno** (Helm): admission-контроллер. Политики в виде `ValidatingPolicy` (CEL, `policies.kyverno.io/v1`). Политики 01, 02, 03 и 05 действуют только в неймспейсах с меткой `lab=true` (03 ещё и `exec-protected=true`). Политики 04a и 04b кластерные, потому что `ClusterRoleBinding` и `ClusterRole` не живут в неймспейсе. Они существуют в кластере только на время `make verify`, `make verify-all` и `make demo`, и удаляются сразу после (`make clean` снимает всё по метке `app.kubernetes.io/part-of=k8s-security-lab`).

## Сценарии

| № | Сценарий | MITRE ATT&CK for Containers | Детект Falco | Блокировка Kyverno |
|---|---|---|---|---|
| [01](attacks/01-privileged-hostpath-escape) | Побег на ноду из privileged-пода с hostPath | T1611 Escape to Host | `LAB Host escape tooling`, `LAB Write to host filesystem`, `Read sensitive file untrusted` | запрет privileged, hostPath, hostPID |
| [02](attacks/02-sa-token-theft) | Кража токена сервисного аккаунта и вызовы API | T1552.007 Container API | `LAB Service account token read`, `LAB Container connects to Kubernetes API` | `automountServiceAccountToken: false` |
| [03](attacks/03-exec-secrets) | exec в контейнер и чтение секретов | T1609 Container Administration Command, T1552.001 Credentials In Files | `LAB Shell spawned in container`, `LAB Application secret read` | запрет exec и `kubectl debug` в защищённом ns, запрет секретов в env |
| [04](attacks/04-rbac-privesc) | Повышение до cluster-admin через ошибку RBAC | T1098.006 Additional Container Cluster Roles | `LAB Service account token read`, `LAB Container connects to Kubernetes API` | cluster-admin только для группы из allowlist (не ServiceAccount, User или чужая Group), запрет bind, escalate, impersonate и `*` в ролях |
| [05](attacks/05-miner-image) | Майнер-подобный процесс и недоверенный образ | T1496 Resource Hijacking, T1204.003 Malicious Image | `LAB Miner-like command line`, `LAB Execution from writable temp dir in container`, `Drop and execute new binary in container` | readOnlyRootFilesystem, non-root, drop ALL, доверенные реестры |

## Быстрый старт

Требования: Docker (с доступом к сокету; нужен и для `make test`, потому что `falco -V` проверяет правила в контейнере), [kind](https://kind.sigs.k8s.io/), kubectl, Helm, make, python3 с `yamllint` и `pyyaml` (`pip install yamllint pyyaml`), [Kyverno CLI](https://kyverno.io/docs/kyverno-cli/) 1.20 (для `make policy-test`). Образ ноды kind и образы Falco и лабы закреплены по digest. Ядро хоста с BTF (`/sys/kernel/btf/vmlinux`) для modern eBPF.

```bash
make up              # kind + Kyverno + Falco, около 1-2 минут после скачивания образов
make attack N=01     # атака 01 и алерты Falco
make verify N=01     # политики Kyverno: уязвимый манифест отклонён, безопасный прошёл
make demo            # все пять сценариев подряд и проверка всех политик вместе (verify-all)
make verify-all      # все политики сразу: hardened-манифесты проходят, vulnerable отклонены
make clean           # снять всё, что лаба создала в кластере (по метке)
make test            # линтеры, валидация правил Falco и kyverno test (кластер не нужен)
make down            # удалить кластер
```

`make attack` и `make verify` сами убирают за собой: и при успехе, и при ошибке. Чтобы после атаки рассмотреть поды, запустите `KEEP=1 make attack N=01`, потом `make clean`. Атаки выполняются только внутри kind: «хост» в сценарии 01 это нода-контейнер, а не ваш компьютер.

## Ресурсы

Замеры на Debian 13, ядро 6.12, Docker 26:

| Что | Значение |
|---|---|
| Скачивание образов | около 1 ГБ (kind-нода, Falco, Kyverno, служебные образы) |
| Диск | около 2 ГБ под образы Docker |
| Память | кластер целиком занимает около 1,2 ГБ. Закладывайте 4 ГБ свободной ОЗУ, для комфортной работы с Docker Desktop 8 ГБ |
| Процессор | 2 ядра хватает |
| Время `make up` | около 75 секунд при прогретом кэше образов |

## Результаты прогона

Всё ниже получено живьём на кластере kind (Kubernetes 1.37, Falco 0.45.2 с modern eBPF, Kyverno 1.20.0), см. подробнее в [`docs/results.md`](docs/results.md).

| № | Атака удалась без политик | Алертов Falco | Политика блокирует уязвимый манифест | Безопасный манифест проходит |
|---|---|---|---|---|
| 01 | да (чтение `/etc/shadow` ноды, запись на ноду) | 7 | да | да |
| 02 | да (секрет прочитан через API) | 14 | да | да |
| 03 | да (пароль БД и ключ API прочитаны) | 6 | да (exec и env) | да |
| 04 | да (получен cluster-admin) | 8 | да (обе политики, атака остановлена) | да |
| 05 | да (дроппер запущен из /tmp и по относительному пути из /dev/shm) | 14 | да (включая чужой реестр) | да |

Пример алерта Falco из сценария 01:

```text
Critical Host escape tooling in container (cmd=chroot /host sh -c hostname; cat /etc/shadow | head -3
  user=root container=tools image=docker.io/library/busybox pod=debug-tools ns=lab privileged=true)
```

Пример отказа Kyverno из сценария 03:

```text
error: unable to upgrade connection: admission webhook "vpol.validate.kyverno.svc-fail" denied the request:
Policy lab-03-deny-exec-in-protected-ns failed: kubectl exec, attach и kubectl debug (ephemeral-контейнеры) в защищённом неймспейсе запрещены (T1609). Отладка только через break-glass процедуру.
```

Тесты политик: 93 проверки в `kyverno test` (10 + 6 + 7 + 24 + 46), все проходят (`make policy-test`). Для каждой политики есть плохие случаи по каждому условию отдельно, безопасные случаи и граничные (init и ephemeral-контейнеры, Group и User в binding). Проверка на мутацию: убрал по условию из политик, тесты это замечают.

## Что проверено, а что нет

Проверено вживую: создание кластера, установка Falco и Kyverno, все пять атак, все алерты Falco, все блокировки Kyverno, `make up`, `make demo` и `make capture` с проверкой `verify-all`, `make test`. Отдельно вживую:
- обход запрета exec через `kubectl debug` без политики работает, с политиками 01, 03 и 05 отклонён;
- binding `cluster-admin` на Group и User без политики создаётся, с 04a отклонён;
- запуск дроппера по относительному пути из `/dev/shm` ловится Falco;
- автогенерация Kyverno для Deployment работает (Deployment с privileged-подом отклоняется при `apply`);
- защита контекста: с чужим контекстом kubectl `make attack/verify/clean` ничего не меняют, а `make clean` не трогает чужие политики.

Не проверено:
- Запуск на Windows и macOS через Docker Desktop. Falco modern eBPF требует ядро с BTF, на WSL2 это обычно есть, но я не гонял.
- Workflow GitHub Actions ([`docs/ci.yml.example`](docs/ci.yml.example)): не запускался, потому что токен, которым публиковался репозиторий, не имеет права на `.github/workflows`. Положите файл в `.github/workflows/ci.yml` сами.
- Детект на уровне API (`k8saudit`, аудит Kubernetes) не реализован, в лабе его нет. Поэтому Falco не видит саму смену RBAC в сценарии 04, а в сценариях 02 и 03 детект остаётся эвристикой по системным вызовам в контейнере (чтение токена, shell, обращения к API), а не фактом вызова `pods/exec` или `secrets.get`. Алерты можно получить и от легитимной активности, и наоборот exec без shell (`kubectl exec -- cat`) не даст алерта.
- Политика запрета `exec` и `debug` проверяется только вживую (Kyverno CLI не вычисляет подресурсы `pods/exec` и `pods/ephemeralcontainers`).
- Pod Security Standards не заменены целиком: 05a это подмножество профиля restricted. Тег образа мутабелен, надёжнее digest (политика 05b его принимает, но не требует). Политика 05c требует seccomp RuntimeDefault или Localhost; она покрыта `kyverno test`. Живой `make verify` с 05c на кластере в этом изменении не перезапускался, но `hardened.yaml` уже задаёт RuntimeDefault.
- Лаба не проверяет имена ролей: исключение системных ролей в 04b задаётся по имени, роль с таким именем обходит проверку.

## Нюансы и грабли

- Falco нужно ставить до подов, которые вы хотите наблюдать. Для контейнеров, уже запущенных до старта Falco, не подтягиваются имена подов и неймспейсов, и правила с `k8s.ns.name` молчат. `make up` ставит Falco сразу.
- По умолчанию Falco срабатывает только первым подошедшим правилом на событие. В [`setup/falco-values.yaml`](setup/falco-values.yaml) включено `rule_matching: all`, иначе кастомные правила не видят событий, которые уже поймало стандартное.
- Falco становится `Ready` раньше, чем открывает eBPF-движок. Скрипты ждут его по логу и добавляют паузу.
- CoreDNS запускается в одной реплике. На ядрах без модуля netfilter `statistic` (у меня так на песочнице) kube-proxy не может балансировать два пода, и Kyverno-webhook с DNS перестают отвечать. Одна реплика ещё и экономит память.
- Политики обязаны быть узкими: в реальном кластере они заденут системные поды. Здесь это решено меткой неймспейса `lab=true`. Исключение 04a и 04b: они кластерные и поэтому живут в кластере только во время проверки.
- Kyverno CLI не умеет `namespaceSelector`, поэтому [`scripts/test-policies.sh`](scripts/test-policies.sh) гоняет тесты по копии политик без этого блока. Правила `validations` при этом те же самые.
- Все пароли и ключи в манифестах выдуманные и нужны только лабе.

## Структура

```text
attacks/NN-*/     vulnerable.yaml, attack.sh, policy*.yaml, hardened.yaml, tests/, captured/, README.md
falco/            кастомные правила Falco
setup/            конфиги kind, Falco, Kyverno, неймспейсы
scripts/          up, down, attack, verify, verify-all, clean, lint, test-policies, dev/gen_tests.py (генератор тестов)
docs/             результаты прогона, пример CI
Makefile          up, down, attack, verify, verify-all, clean, demo, test, capture
```

## Как расширять

1. Скопируйте любую папку в `attacks/`, поменяйте номер и название.
2. Положите `vulnerable.yaml`, `attack.sh` (с маркером `ATTACK-RESULT: success`), `expected-falco.txt`, `policy.yaml`, `hardened.yaml`, `tests/`. Манифесты и политики помечайте меткой `app.kubernetes.io/part-of=k8s-security-lab`, по ней работает `make clean`.
3. `make attack N=06 && make verify N=06`, затем `CAPTURE=1` чтобы сохранить вывод.

## Лицензия

MIT, см. [LICENSE](LICENSE).
