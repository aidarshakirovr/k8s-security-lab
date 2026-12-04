#!/usr/bin/env bash
# Убирает всё, что создают сценарии: политики лабы и поды в lab и lab-prod.
source "$(dirname "$0")/lib.sh"
require_context
for n in $(all_scenarios); do cleanup_scenario "$n"; done
delete_lab_policies
kubectl delete pod --all -n lab --now --ignore-not-found
kubectl delete pod --all -n lab-prod --now --ignore-not-found
