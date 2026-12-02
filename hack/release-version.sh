#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
VERSION=$(awk -F: '
  $1 == "appVersion" {
    value = $2
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
    gsub(/"/, "", value)
    print value
    exit
  }
' "$ROOT/charts/kubecap/Chart.yaml")
if [[ -z $VERSION || $VERSION == dev ]]; then
  printf 'Chart appVersion must be a non-empty release identity, got %q\n' "$VERSION" >&2
  exit 1
fi
printf '%s\n' "$VERSION"
