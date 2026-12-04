# Дополнительная проверка 03: запрет exec и kubectl debug в защищённом неймспейсе.
# hardened.yaml уже применён, под payments запущен.
kubectl -n lab-prod wait --for=condition=Ready pod/payments --timeout=90s >/dev/null
echo "== kubectl exec в защищённый неймспейс должен быть отклонён"
expect_denied "exec в lab-prod" kubectl -n lab-prod exec payments -- cat /etc/app-secrets/api-key
echo
echo "== Обход через ephemeral-контейнер: kubectl debug в защищённом неймспейсе должен быть отклонён"
expect_denied "kubectl debug в lab-prod" kubectl -n lab-prod debug payments --image=docker.io/library/busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 --target=app -- sleep 30
echo
echo "== exec в обычный неймспейс lab остаётся разрешённым"
kubectl -n lab run exec-ok --image=docker.io/library/busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 --restart=Never --overrides='{"spec":{"automountServiceAccountToken":false}}' -- sleep 60 >/dev/null
kubectl -n lab wait --for=condition=Ready pod/exec-ok --timeout=90s >/dev/null
expect_allowed "exec в lab" kubectl -n lab exec exec-ok -- id
kubectl -n lab delete pod exec-ok --now >/dev/null
