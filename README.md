# k8s-security-lab

Лаборатория по безопасности Kubernetes на одном ноутбуке: пять реальных атак на кластер, для каждой видно, **как это ловит Falco** и **как это блокирует Kyverno**.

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
- **Kyverno** (Helm): admission-контроллер. Политики в виде `ValidatingPolicy` (CEL, `policies.kyverno.io/v1`). Включены только в неймспейсах с меткой `lab=true`.

## Сценарии

| № | Сценарий | MITRE ATT&CK for Containers | Детект Falco | Блокировка Kyverno |
|---|---|---|---|---|
| [01](attacks/01-privileged-hostpath-escape) | Побег на ноду из privileged-пода с hostPath | T1611 Escape to Host | `LAB Host escape tooling`, `LAB Write to host filesystem`, `Read sensitive file untrusted` | запрет privileged, hostPath, hostPID |
| [02](attacks/02-sa-token-theft) | Кража токена сервисного аккаунта и вызовы API | T1552.007 Container API | `LAB Service account token read`, `LAB Container connects to Kubernetes API` | `automountServiceAccountToken: false` |
| [03](attacks/03-exec-secrets) | exec в контейнер и чтение секретов | T1609 Container Administration Command, T1552.001 Credentials In Files | `LAB Shell spawned by exec`, `LAB Application secret read` | запрет exec в защищённом ns, запрет секретов в env |
| [04](attacks/04-rbac-privesc) | Повышение до cluster-admin через ошибку RBAC | T1098.006 Additional Container Cluster Roles | `LAB Service account token read`, `LAB Container connects to Kubernetes API` | запрет cluster-admin для ServiceAccount, запрет bind и escalate в ClusterRole |
| [05](attacks/05-miner-image) | Майнер-подобный процесс и недоверенный образ | T1496 Resource Hijacking, T1204.003 Malicious Image | `LAB Miner-like command line`, `LAB Execution from writable temp dir`, `Drop and execute new binary` | readOnlyRootFilesystem, non-root, доверенные реестры |

## Быстрый старт

Требования: Docker (с доступом к сокету), [kind](https://kind.sigs.k8s.io/), kubectl, Helm, [Kyverno CLI](https://kyverno.io/docs/kyverno-cli/) (только для `make policy-test`), make. Ядро хоста с BTF (`/sys/kernel/btf/vmlinux`) для modern eBPF.

```bash
make up              # kind + Kyverno + Falco, около 1-2 минут после скачивания образов
make attack N=01     # атака 01 и алерты Falco
make verify N=01     # политики Kyverno: уязвимый манифест отклонён, безопасный прошёл
make demo            # все пять сценариев подряд
make test            # линтеры, валидация правил Falco и kyverno test (кластер не нужен)
make down            # удалить кластер
```

Все `attack` и `verify` сами чистят за собой. Атаки выполняются только внутри kind: «хост» в сценарии 01 это нода-контейнер, а не ваш компьютер.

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
| 05 | да (дроппер запущен из /tmp) | 10 | да (включая чужой реестр) | да |

Пример алерта Falco из сценария 01:

```text
Critical Host escape tooling in container (cmd=chroot /host sh -c hostname; cat /etc/shadow | head -3
  user=root container=tools image=docker.io/library/busybox pod=debug-tools ns=lab privileged=true)
```

Пример отказа Kyverno из сценария 03:

```text
error: unable to upgrade connection: admission webhook "vpol.validate.kyverno.svc-fail" denied the request:
Policy lab-03-deny-exec-in-protected-ns failed: kubectl exec и attach в защищённом неймспейсе запрещены (T1609).
```

Тесты политик: 21 проверка в `kyverno test`, все проходят (`make policy-test`).

## Что проверено, а что нет

Проверено вживую: создание кластера, установка Falco и Kyverno, все пять атак, все алерты Falco, все блокировки Kyverno, `make up`, `make demo`, `make test` на чистом кластере.

Не проверено:
- Запуск на Windows и macOS через Docker Desktop. Falco modern eBPF требует ядро с BTF, на WSL2 это обычно есть, но я не гонял.
- Workflow GitHub Actions ([`docs/ci.yml.example`](docs/ci.yml.example)): не запускался, потому что токен, которым публиковался репозиторий, не имеет права на `.github/workflows`. Положите файл в `.github/workflows/ci.yml` сами.
- Детект самой смены RBAC в сценарии 04: нужен аудит Kubernetes и плагин `k8saudit`, в лабе его нет.
- Политика запрета `exec` проверяется только вживую (Kyverno CLI не вычисляет подресурс `pods/exec`).

## Нюансы и грабли

- Falco нужно ставить до подов, которые вы хотите наблюдать. Для контейнеров, уже запущенных до старта Falco, не подтягиваются имена подов и неймспейсов, и правила с `k8s.ns.name` молчат. `make up` ставит Falco сразу.
- По умолчанию Falco срабатывает только первым подошедшим правилом на событие. В [`setup/falco-values.yaml`](setup/falco-values.yaml) включено `rule_matching: all`, иначе кастомные правила не видят событий, которые уже поймало стандартное.
- Falco становится `Ready` раньше, чем открывает eBPF-движок. Скрипты ждут его по логу и добавляют паузу.
- CoreDNS запускается в одной реплике. На ядрах без модуля netfilter `statistic` (у меня так на песочнице) kube-proxy не может балансировать два пода, и Kyverno-webhook с DNS перестают отвечать. Одна реплика ещё и экономит память.
- Политики обязаны быть узкими: в реальном кластере они заденут системные поды. Здесь это решено меткой неймспейса `lab=true`.
- Kyverno CLI не умеет `namespaceSelector`, поэтому [`scripts/test-policies.sh`](scripts/test-policies.sh) гоняет тесты по копии политик без этого блока. Правила `validations` при этом те же самые.
- Все пароли и ключи в манифестах выдуманные и нужны только лабе.

## Структура

```text
attacks/NN-*/     vulnerable.yaml, attack.sh, policy*.yaml, hardened.yaml, tests/, captured/, README.md
falco/            кастомные правила Falco
setup/            конфиги kind, Falco, Kyverno, неймспейсы
scripts/          up, down, attack, verify, lint, test-policies
docs/             результаты прогона, пример CI
Makefile          up, down, attack, verify, demo, test, capture
```

## Как расширять

1. Скопируйте любую папку в `attacks/`, поменяйте номер и название.
2. Положите `vulnerable.yaml`, `attack.sh`, `policy.yaml`, `hardened.yaml`, `tests/`.
3. `make attack N=06 && make verify N=06`, затем `CAPTURE=1` чтобы сохранить вывод.

## Лицензия

MIT, см. [LICENSE](LICENSE).
