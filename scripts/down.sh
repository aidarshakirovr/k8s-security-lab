#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
need kind
kind delete cluster --name "$CLUSTER"
