#!/usr/bin/env bash
# Статические проверки без кластера: yamllint, синтаксис bash, валидация правил Falco.
source "$(dirname "$0")/lib.sh"
cd "$ROOT"
rc=0

log "yamllint"
if command -v yamllint >/dev/null; then yamllint -c .yamllint.yaml . || rc=1; else echo "yamllint не найден, пропускаю (pip install yamllint)"; fi

log "bash -n"
for f in scripts/*.sh attacks/*/*.sh; do bash -n "$f" || rc=1; done

log "falco -V (валидация правил)"
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
  docker run --rm -v "$ROOT/falco:/lab:ro" falcosecurity/falco:0.45.2 \
    falco -V /etc/falco/falco_rules.yaml -V /lab/lab-rules.yaml 2>&1 | grep -E ': Ok|rror|arning' || rc=1
else
  echo "docker недоступен, пропускаю"
fi
exit $rc
