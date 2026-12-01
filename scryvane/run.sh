#!/usr/bin/env bash
# SCRYVANE launcher — zero-dependency, Python 3.10+ stdlib only.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$(dirname "$HERE")"          # parent dir so `scryvane` package resolves
export SCRYVANE_PORT="${SCRYVANE_PORT:-8787}"
export SCRYVANE_HOST="${SCRYVANE_HOST:-0.0.0.0}"
exec python3 -m scryvane.core.server
