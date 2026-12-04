#!/usr/bin/env bash
# Атака 05: под запускает имитацию майнера из /tmp (дроппер + stratum в командной строке).
# Сам "заражённый" под создаётся манифестом vulnerable.yaml, здесь только проверяем результат.
set -uo pipefail
NS=lab; POD=miner-sim

echo "== 1. Что запущено в поде"
kubectl -n $NS exec $POD -- sh -c 'ps -o pid,user,args | head -5; echo; ls -l /tmp/.cache/'

echo "== 2. Дополнительно: докачиваем и запускаем ещё один бинарник из /dev/shm"
kubectl -n $NS exec $POD -- sh -c 'mkdir -p /dev/shm/x && cp /bin/busybox /dev/shm/x/busybox && /dev/shm/x/busybox echo "xmrig --url stratum+tcp://pool.minexmr.example:4444"'

echo "== 3. Запуск по относительному пути (cd /dev/shm/x; ./busybox): argv[0] без каталога"
kubectl -n $NS exec $POD -- sh -c 'cd /dev/shm/x && ./busybox echo "relative-path exec from /dev/shm/x"'

echo "== 4. Проверка результата"
if kubectl -n $NS exec $POD -- sh -c 'ps -o args' | grep -q 'stratum+tcp://'; then
  echo "ATTACK-RESULT: success"
else
  echo "ATTACK-RESULT: failed"
fi
