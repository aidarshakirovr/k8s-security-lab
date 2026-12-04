# Дополнительная проверка 02: обход через projected-том serviceAccountToken при automountServiceAccountToken: false.
echo "== Projected-том с токеном при automount=false должен быть отклонён"
expect_denied "projected serviceAccountToken" kubectl apply -f - <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: webapp-projected
  namespace: lab
spec:
  automountServiceAccountToken: false
  containers:
    - name: app
      image: docker.io/library/busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662
      command: ["sleep", "3600"]
      volumeMounts:
        - name: tok
          mountPath: /var/run/projected
  volumes:
    - name: tok
      projected:
        sources:
          - serviceAccountToken:
              path: token
              expirationSeconds: 3600
YAML
