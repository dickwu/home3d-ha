#!/bin/sh
# A real Home Assistant on http://127.0.0.1:18123 that can only talk to this Mac.
#
#   live_ha.sh {start|stop|status|sockets|reset}
#
# start    copies the integration into a private config directory and starts HA in the loopback sandbox
# sockets  lists the sockets of that HA; fails if one listens beyond 127.0.0.1
# reset    deletes the config directory (HA must be stopped)
#
# HOME3D_SCRATCH      where venvs, config, logs and tokens live      (default /tmp/home3d-phase1/ha)
# HOME3D_HA_VENV      a venv made by setup_venv.sh           (default $HOME3D_SCRATCH/venv-2026.12)
# HOME3D_TRUST_ROOTS  trust_roots.json to install; without it the plugin refuses to pair
set -eu
tools=$(cd "$(dirname "$0")" && pwd)
base=${HOME3D_SCRATCH:-/tmp/home3d-phase1/ha}
venv=${HOME3D_HA_VENV:-$base/venv-2026.12}
config=$base/config
pidfile=$base/hass.pid

running() { [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; }

prepare() {
  mkdir -p "$config/custom_components" "$config/.storage"
  cp "$tools/live_config/configuration.yaml" "$config/configuration.yaml"
  rm -rf "$config/custom_components/home3d"
  cp -R "$tools/../custom_components/home3d" "$config/custom_components/home3d"
  if [ -n "${HOME3D_TRUST_ROOTS:-}" ]; then
    cp "$HOME3D_TRUST_ROOTS" "$config/custom_components/home3d/trust_roots.json"
  else
    echo "HOME3D_TRUST_ROOTS is not set: the plugin will refuse to pair"
  fi
  # HA 2026.12 keeps its HTTP settings here and only tries YAML ones for 5 minutes, then falls back to
  # "stable" and restarts. Stable must therefore be loopback, or HA would come back on 0.0.0.0:8123.
  cat > "$config/.storage/http" <<'JSON'
{"version": 3, "minor_version": 2, "key": "http", "data": {"yaml_migration_done": true, "pending": null, "stable": {
  "server_host": ["127.0.0.1"], "server_port": 18123, "cors_allowed_origins": [], "login_attempts_threshold": -1,
  "ip_ban_enabled": true, "ssl_profile": "intermediate_v6", "use_x_frame_options": true,
  "ssl_peer_certificate_remote": false, "created_at": "2026-12-23T00:00:00+00:00", "error": null, "error_message": null}}}
JSON
  # Skip only the onboarding step that would add met.no, radio_browser and google_translate.
  [ -f "$config/.storage/onboarding" ] || cat > "$config/.storage/onboarding" <<'JSON'
{"version": 4, "minor_version": 1, "key": "onboarding", "data": {"done": ["core_config", "analytics"]}}
JSON
}

# TCP listeners and every UDP socket must be on 127.0.0.1.
beyond_loopback() {
  { lsof -nP -a -p "$(cat "$pidfile")" -iTCP -sTCP:LISTEN -Fn; lsof -nP -a -p "$(cat "$pidfile")" -iUDP -Fn; } \
    | grep '^n' | grep -v '^n127\.0\.0\.1:' || true
}

stop() {
  pid=$(cat "$pidfile"); kill -TERM "$pid"
  i=0
  while kill -0 "$pid" 2>/dev/null; do
    i=$((i + 1)); [ $i -gt 60 ] && { echo "still running after 30 s"; exit 1; }
    sleep 0.5
  done
  rm -f "$pidfile"; echo "stopped $pid"
}

case ${1:-} in
  start)
    running && { echo "already running, pid $(cat "$pidfile")"; exit 0; }
    [ -z "$(lsof -nP -t -iTCP:18123 -sTCP:LISTEN)" ] || { echo "port 18123 is taken by another process"; exit 1; }
    prepare
    "$tools/sandboxed.sh" "$venv/bin/python" "$tools/run_hass.py" --self-test > "$base/guard.out" 2>&1 \
      || { echo "not starting: loopback-only networking is not enforced"; cat "$base/guard.out"; exit 1; }
    PYTHONDONTWRITEBYTECODE=1 nohup "$tools/sandboxed.sh" "$venv/bin/python" "$tools/run_hass.py" \
      -c "$config" --log-no-color > "$base/hass.out" 2>&1 < /dev/null &
    echo $! > "$pidfile"
    i=0
    until curl -fs -o /dev/null http://127.0.0.1:18123/manifest.json; do
      i=$((i + 1)); [ $i -gt 240 ] && { echo "did not start"; stop; exit 1; }
      running || { echo "exited early"; tail -30 "$base/hass.out"; exit 1; }
      sleep 0.5
    done
    open=$(beyond_loopback)
    [ -z "$open" ] || { stop; echo "it was listening beyond loopback: $open"; exit 1; }
    echo "started, pid $(cat "$pidfile")" ;;
  stop) running && stop || { echo "not running"; rm -f "$pidfile"; } ;;
  status) running && echo "running, pid $(cat "$pidfile")" || echo "not running" ;;
  sockets)
    running || { echo "not running"; exit 1; }
    lsof -nP -i -a -p "$(cat "$pidfile")"
    open=$(beyond_loopback)
    [ -z "$open" ] || { echo "listening beyond loopback: $open"; exit 1; } ;;
  reset) running && { echo "stop it first"; exit 1; }; rm -rf "$config"; echo "config removed" ;;
  *) sed -n '2,14s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
