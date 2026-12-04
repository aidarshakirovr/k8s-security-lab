# Дополнительная проверка 03: политика запрета exec (работает на подресурсе pods/exec).
# hardened.yaml уже применён, под payments запущен.
kubectl -n lab-prod wait --for=condition=Ready pod/payments --timeout=90s >/dev/null
echo "== kubectl exec в защищённый неймспейс должен быть отклонён"
expect_denied "exec в lab-prod" kubectl -n lab-prod exec payments -- cat /etc/app-secrets/api-key
echo
echo "== exec в обычный неймспейс lab остаётся разрешённым"
kubectl -n lab run exec-ok --image=busybox:1.36 --restart=Never --overrides='{"spec":{"automountServiceAccountToken":false}}' -- sleep 60 >/dev/null
kubectl -n lab wait --for=condition=Ready pod/exec-ok --timeout=90s >/dev/null
expect_allowed "exec в lab" kubectl -n lab exec exec-ok -- id
kubectl -n lab delete pod exec-ok --now >/dev/null
