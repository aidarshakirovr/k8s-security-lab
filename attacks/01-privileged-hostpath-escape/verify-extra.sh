# Дополнительные проверки 01 (hardened.yaml уже применён, под debug-tools запущен).
kubectl -n lab wait --for=condition=Ready pod/debug-tools --timeout=90s >/dev/null

echo "== Обход через ephemeral-контейнер: kubectl debug --profile=sysadmin (privileged) должен быть отклонён"
expect_denied "kubectl debug sysadmin" kubectl -n lab debug debug-tools --image=docker.io/library/busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 --target=tools --profile=sysadmin -- sleep 30

echo
echo "== Область действия: тот же опасный под вне неймспейсов с меткой lab=true не затрагивается"
expect_allowed "hostPID-под в default" kubectl -n default run scope-check --image=docker.io/library/busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 --restart=Never --overrides='{"spec":{"hostPID":true}}' -- sleep 5
kubectl -n default delete pod scope-check --now --ignore-not-found >/dev/null

echo
echo "== Контроллеры: privileged-Deployment отклоняется сразу (Kyverno autogen для Deployment, StatefulSet и др.)"
expect_denied "privileged Deployment" kubectl -n lab apply -f - <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: priv-deploy
  namespace: lab
spec:
  replicas: 1
  selector:
    matchLabels: {app: priv-deploy}
  template:
    metadata:
      labels: {app: priv-deploy}
    spec:
      containers:
        - name: c
          image: docker.io/library/busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662
          command: ["sleep", "3600"]
          securityContext:
            privileged: true
YAML
