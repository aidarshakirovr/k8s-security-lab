#!/usr/bin/env bash
# Запускает kyverno test для всех сценариев (или для одного: ./test-policies.sh 03).
#
# Kyverno CLI не умеет вычислять namespaceSelector (у него нет живых неймспейсов),
# поэтому тесты идут по копии репозитория, где из policy*.yaml вырезан блок
# namespaceSelector. Логика validations при этом остаётся ровно такой же, как в кластере.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SEL="${1:-}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
cp -r "$ROOT/attacks" "$TMP/attacks"

python3 - "$TMP/attacks" <<'PY'
import pathlib, sys
for p in pathlib.Path(sys.argv[1]).glob("*/policy*.yaml"):
    out, skip_indent = [], None
    for line in p.read_text().splitlines():
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        if skip_indent is not None:
            if stripped and indent > skip_indent:
                continue
            skip_indent = None
        if stripped.startswith("namespaceSelector:"):
            skip_indent = indent
            continue
        out.append(line)
    p.write_text("\n".join(out) + "\n")
PY

rc=0
for d in "$TMP"/attacks/${SEL}*/; do
  [ -d "$d/tests" ] || continue
  echo "### $(basename "$d")"
  kyverno test "$d/tests" 2>&1 | grep -vE "^\s*(Loading|Applying|Checking)" || true
  kyverno test "$d/tests" >/dev/null 2>&1 || rc=1
done
exit $rc
