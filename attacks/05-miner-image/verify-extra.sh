# Дополнительная проверка 05: образ из недоверенного реестра отклоняется ещё до скачивания.
echo
echo "== Образ из недоверенного реестра должен быть отклонён"
expect_denied "quay.io/evil/xmrig:latest" kubectl -n lab run evil --image=quay.io/evil/xmrig:latest --restart=Never
