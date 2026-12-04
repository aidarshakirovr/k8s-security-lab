# k8s-security-lab: управление лабой.
# N задаёт номер сценария: make attack N=01
SHELL := /bin/bash
N ?= 01

.PHONY: help up down status attack verify test lint policy-test demo capture clean

help:
	@echo "make up            - поднять kind + Falco + Kyverno (~1-2 минуты)"
	@echo "make attack N=01   - выполнить атаку N и показать алерты Falco"
	@echo "make verify N=01   - применить политики Kyverno и проверить блокировку"
	@echo "make demo          - все 5 сценариев: атака, затем проверка политик"
	@echo "make test          - статические проверки и kyverno test (кластер не нужен)"
	@echo "make capture       - демо с сохранением вывода в attacks/*/captured/"
	@echo "make status        - состояние подов Falco и Kyverno"
	@echo "make down          - удалить кластер"

up:
	@scripts/up.sh

down:
	@scripts/down.sh

status:
	@kubectl get pods -A | grep -E 'falco|kyverno|lab' || true
	@kubectl get validatingpolicy 2>/dev/null || true

attack:
	@scripts/attack.sh $(N)

verify:
	@scripts/verify.sh $(N)

demo:
	@for n in 01 02 03 04 05; do scripts/attack.sh $$n && scripts/verify.sh $$n || exit 1; done

capture:
	@for n in 01 02 03 04 05; do CAPTURE=1 scripts/attack.sh $$n && CAPTURE=1 scripts/verify.sh $$n || exit 1; done

lint:
	@scripts/lint.sh

policy-test:
	@scripts/test-policies.sh

test: lint policy-test

clean:
	@kubectl delete validatingpolicy --all --ignore-not-found
	@kubectl delete pod --all -n lab --now --ignore-not-found
	@kubectl delete pod --all -n lab-prod --now --ignore-not-found
