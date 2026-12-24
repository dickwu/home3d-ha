#!/bin/sh
# Boots a real Home Assistant in the loopback sandbox, pairs it with a mock backend, drives floors, states,
# events and history through it, restarts it, and stops everything. Keeps its files in $HOME3D_SCRATCH/check.
set -eu
tools=$(cd "$(dirname "$0")" && pwd)
base=${HOME3D_SCRATCH:-/tmp/home3d-phase1/ha}
export HOME3D_HA_VENV="${HOME3D_HA_VENV:-$base/venv-2026.12}"
export HOME3D_SCRATCH="$base/check"
export HOME3D_TRUST_ROOTS="$HOME3D_SCRATCH/trust_roots.json"
export PYTHONDONTWRITEBYTECODE=1
mkdir -p "$HOME3D_SCRATCH"
trap '"$tools/live_ha.sh" stop' EXIT
"$tools/live_ha.sh" reset
"$HOME3D_HA_VENV/bin/python" "$tools/live_check.py"
