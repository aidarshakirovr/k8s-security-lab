#!/usr/bin/env bash
# Атака 05: под запускает имитацию майнера из /tmp (дроппер + stratum в командной строке).
# Сам "заражённый" под создаётся манифестом vulnerable.yaml, здесь только проверяем результат.
set -uo pipefail
NS=lab; POD=miner-sim

echo "== 1. Что запущено в поде"
kubectl -n $NS exec $POD -- sh -c 'ps -o pid,user,args | head -5; echo; ls -l /tmp/.cache/'

echo "== 2. Дополнительно: докачиваем и запускаем ещё один бинарник из /dev/shm"
kubectl -n $NS exec $POD -- sh -c 'mkdir -p /dev/shm/x && cp /bin/busybox /dev/shm/x/busybox && /dev/shm/x/busybox echo "xmrig --url stratum+tcp://pool.minexmr.example:4444"'
