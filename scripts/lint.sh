#!/usr/bin/env bash
# Статические проверки без кластера: yamllint, синтаксис bash, валидация правил Falco.
# Если нужного инструмента нет, скрипт падает. Пропустить проверку можно явно: ALLOW_SKIP=1.
source "$(dirname "$0")/lib.sh"
cd "$ROOT"
FALCO_IMAGE="falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e"
rc=0
skip() { if [ "${ALLOW_SKIP:-0}" = "1" ]; then echo "ПРОПУЩЕНО (ALLOW_SKIP=1): $1"; else echo "FAIL: $1 (ALLOW_SKIP=1 чтобы пропустить)"; rc=1; fi; }

log "yamllint"
if command -v yamllint >/dev/null; then yamllint -c .yamllint.yaml . || rc=1; else skip "yamllint не найден (pip install yamllint)"; fi

log "bash -n"
for f in scripts/*.sh attacks/*/*.sh; do bash -n "$f" || rc=1; done

log "falco -V (валидация правил)"
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
  OUT="$(docker run --rm -v "$ROOT/falco:/lab:ro" "$FALCO_IMAGE" \
    falco -V /etc/falco/falco_rules.yaml -V /lab/lab-rules.yaml 2>&1)" || rc=1
  echo "$OUT" | grep -E ': Ok|rror|arning'
  echo "$OUT" | grep -q '/lab/lab-rules.yaml: Ok$' || { echo "FAIL: правила лабы не прошли валидацию или дали предупреждения"; rc=1; }
else
  skip "docker недоступен, правила Falco не проверены"
fi
exit $rc
