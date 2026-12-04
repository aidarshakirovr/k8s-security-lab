#!/usr/bin/env bash
# Убирает ClusterRoleBinding, созданный атакой.
kubectl delete clusterrolebinding ci-runner-pwn --ignore-not-found
