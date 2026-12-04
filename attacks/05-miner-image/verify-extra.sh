# Дополнительные проверки 05 (hardened.yaml уже применён, под worker запущен).
kubectl -n lab wait --for=condition=Ready pod/worker --timeout=90s >/dev/null
echo
echo "== Образ из недоверенного реестра должен быть отклонён"
expect_denied "quay.io/evil/xmrig:latest" kubectl -n lab run evil --image=quay.io/evil/xmrig:latest --restart=Never
echo
echo "== Обход через ephemeral-контейнер: kubectl debug с недоверенным образом должен быть отклонён"
expect_denied "kubectl debug с quay.io" kubectl -n lab debug worker --image=quay.io/evil/xmrig:1.0 --target=worker -- sleep 30
echo
echo "== Ephemeral-контейнер без жёсткого securityContext (профиль по умолчанию) тоже отклоняется"
expect_denied "kubectl debug без securityContext" kubectl -n lab debug worker --image=docker.io/library/busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 --target=worker -- sleep 30
