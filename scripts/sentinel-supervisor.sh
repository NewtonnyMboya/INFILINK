#!/usr/bin/env bash
# Dedicated lifecycle controls for INFILINK SENTINEL and its supervisor.
set -Eeuo pipefail
ROOT="${INFILINK_ROOT:-/root/INFILINK-production}"
DIR="$ROOT/services/sentinel"
STATE="$ROOT/runtime"
LOG="$ROOT/logs"
PYTHON="${PYTHON:-python3}"
mkdir -p "$STATE" "$LOG"

start_one() {
  local name="$1"; shift
  local pidfile="$STATE/$name.pid"
  if [[ -f "$pidfile" ]] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
    echo "$name already running"; return 0
  fi
  rm -f "$pidfile"
  (cd "$DIR" && nohup "$@" >> "$LOG/$name.log" 2>&1 </dev/null & echo $! > "$pidfile")
  sleep 1
  kill -0 "$(cat "$pidfile")" 2>/dev/null || { rm -f "$pidfile"; echo "$name failed to start" >&2; return 1; }
  echo "$name started"
}

stop_one() {
  local name="$1" pidfile="$STATE/$1.pid"
  if [[ -f "$pidfile" ]]; then
    local pid; pid="$(cat "$pidfile")"
    kill -TERM "$pid" 2>/dev/null || true
    for _ in {1..10}; do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
    rm -f "$pidfile"
  fi
  echo "$name stopped"
}

case "${1:-status}" in
  start)
    start_one sentinel env SENTINEL_PORT=8200 "$PYTHON" -m sentinel
    start_one sentinel-supervisor "$PYTHON" -m sentinel.supervisor --config "$DIR/supervisor.json"
    ;;
  stop)
    stop_one sentinel-supervisor
    stop_one sentinel
    ;;
  status)
    curl -fsS --max-time 2 http://127.0.0.1:8200/health || exit 1
    echo
    for name in sentinel sentinel-supervisor; do
      if [[ -f "$STATE/$name.pid" ]] && kill -0 "$(cat "$STATE/$name.pid")" 2>/dev/null; then echo "$name RUNNING"; else echo "$name STOPPED"; fi
    done
    ;;
  logs) tail -n 80 -f "$LOG/sentinel.log" "$LOG/sentinel-supervisor.log" ;;
  *) echo "Usage: $0 {start|stop|status|logs}" >&2; exit 2 ;;
esac
