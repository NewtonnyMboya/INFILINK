#!/usr/bin/env bash
# Native INFILINK IILP service supervisor for Debian PRoot.
# Does not require Docker or systemd. Secrets stay in a mode-0600 runtime file.
set -Eeuo pipefail

ROOT="/root/INFILINK-production"
GATEWAY_DIR="$ROOT/services/iilp-gateway"
STATE="$ROOT/runtime/iilp"
LOG="$ROOT/logs/iilp"
ENV_FILE="${IILP_ENV_FILE:-$ROOT/runtime/iilp-gateway.env}"
SCRIPT="$(readlink -f "$0")"
PY="$GATEWAY_DIR/.venv/bin/python"

mkdir -p "$STATE" "$LOG"

log() { printf '[%s] %s\n' "$(date '+%F %T')" "$*"; }
fail() { log "ERROR: $*"; exit 1; }

load_env() {
    [[ -r "$ENV_FILE" ]] || fail "Runtime env file missing: $ENV_FILE"
    local mode
    mode="$(stat -c '%a' "$ENV_FILE")"
    [[ "$mode" == "600" || "$mode" == "400" ]] || fail "Runtime env file must have mode 0600 or 0400 (currently $mode)"
    set -a
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    set +a
    [[ -n "${IILP_DATABASE_URL:-}" ]] || fail "IILP_DATABASE_URL is required"
    [[ ${#IILP_ADMIN_KEY} -ge 32 ]] || fail "IILP_ADMIN_KEY must contain at least 32 characters"
    [[ ${#IILP_TOKEN_PEPPER} -ge 32 ]] || fail "IILP_TOKEN_PEPPER must contain at least 32 characters"
    [[ -x "$PY" ]] || fail "Gateway virtualenv Python not found: $PY"
    IILP_GATEWAY_BIND="${IILP_GATEWAY_BIND:-127.0.0.1}"
    IILP_GATEWAY_PORT="${IILP_GATEWAY_PORT:-8100}"
}

service_running() {
    local name="$1" pidfile="$STATE/$1.pid" pid args
    [[ -s "$pidfile" ]] || return 1
    pid="$(cat "$pidfile")"
    [[ "$pid" =~ ^[0-9]+$ ]] || { rm -f "$pidfile"; return 1; }
    kill -0 "$pid" 2>/dev/null || { rm -f "$pidfile"; return 1; }
    args="$(ps -p "$pid" -o args= 2>/dev/null || true)"
    [[ "$args" == *"$SCRIPT __run $name "* ]] || { rm -f "$pidfile"; return 1; }
    return 0
}

run_supervised() {
    local name="$1" cwd="$2"
    shift 2
    local child="" delay=2 rc=0 stopping=0
    trap 'stopping=1; if [[ -n "$child" ]]; then kill -TERM "$child" 2>/dev/null || true; wait "$child" 2>/dev/null || true; child=""; fi' TERM INT
    while (( stopping == 0 )); do
        log "$name process starting"
        (cd "$cwd" && exec "$@") &
        child=$!
        if wait "$child"; then rc=0; else rc=$?; fi
        child=""
        (( stopping == 1 )) && break
        if (( rc == 0 )); then
            log "$name exited cleanly; supervisor will stop"
            break
        fi
        log "$name exited with status $rc; restarting in ${delay}s"
        sleep "$delay" &
        child=$!
        wait "$child" || true
        child=""
        if (( delay < 30 )); then delay=$((delay * 2)); fi
        (( delay > 30 )) && delay=30
    done
    log "$name supervisor stopped"
}

start_service() {
    local name="$1" cwd="$2"
    shift 2
    local pidfile="$STATE/$name.pid"
    if service_running "$name"; then
        log "$name already running (PID $(cat "$pidfile"))"
        return 0
    fi
    rm -f "$pidfile"
    nohup "$SCRIPT" __run "$name" "$cwd" "$@" >> "$LOG/$name.log" 2>&1 </dev/null &
    local pid=$!
    printf '%s\n' "$pid" > "$pidfile"
    sleep 1
    if kill -0 "$pid" 2>/dev/null; then
        log "$name supervisor started (PID $pid)"
    else
        rm -f "$pidfile"
        fail "$name supervisor failed; inspect $LOG/$name.log"
    fi
}

stop_service() {
    local name="$1" pidfile="$STATE/$1.pid" pid
    if ! service_running "$name"; then
        rm -f "$pidfile"
        log "$name is not running"
        return 0
    fi
    pid="$(cat "$pidfile")"
    log "Stopping $name (PID $pid)"
    kill -TERM "$pid" 2>/dev/null || true
    for _ in $(seq 1 15); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    if kill -0 "$pid" 2>/dev/null; then
        log "$name did not stop gracefully; sending SIGKILL"
        kill -KILL "$pid" 2>/dev/null || true
    fi
    rm -f "$pidfile"
}

wait_ready() {
    local port="$IILP_GATEWAY_PORT"
    for _ in $(seq 1 25); do
        if curl -fsS --max-time 2 "http://127.0.0.1:$port/ready"; then
            printf '\n'
            return 0
        fi
        sleep 1
    done
    return 1
}

start_all() {
    load_env
    start_service gateway "$GATEWAY_DIR" "$PY" -m uvicorn app:app --host "$IILP_GATEWAY_BIND" --port "$IILP_GATEWAY_PORT"

    if [[ "${IILP_ENABLE_DELIVERY_WORKER:-0}" == "1" ]]; then
        if [[ -n "${IILP_DELIVERY_ADAPTER:-}" ]] || {
            [[ -n "${IILP_FEDERATION_ENDPOINTS:-}" &&
               -n "${IILP_FEDERATION_PEER_TOKENS:-}" &&
               -n "${IILP_FEDERATION_CA_FILE:-}" &&
               -n "${IILP_FEDERATION_CLIENT_CERT_FILE:-}" &&
               -n "${IILP_FEDERATION_CLIENT_KEY_FILE:-}" ]]
        }; then
            start_service delivery-worker "$GATEWAY_DIR" "$PY" delivery_worker.py
        else
            log "delivery-worker not started: configure an approved local adapter or complete federation mTLS settings"
        fi
    else
        log "delivery-worker disabled by IILP_ENABLE_DELIVERY_WORKER"
    fi

    if [[ "${IILP_ENABLE_ALERT_DISPATCHER:-0}" == "1" ]]; then
        if { [[ -n "${IILP_ALERT_WEBHOOK_URL:-}" && -n "${IILP_ALERT_ALLOWED_WEBHOOK_HOSTS:-}" ]]; } ||
           { [[ -n "${IILP_ALERT_SMTP_HOST:-}" && -n "${IILP_ALERT_EMAIL_FROM:-}" && -n "${IILP_ALERT_EMAIL_TO:-}" ]]; }; then
            start_service alert-dispatcher "$GATEWAY_DIR" "$PY" alert_dispatcher.py
        else
            log "alert-dispatcher not started: configure an approved webhook or SMTP channel"
        fi
    else
        log "alert-dispatcher disabled by IILP_ENABLE_ALERT_DISPATCHER"
    fi

    if wait_ready; then
        log "IILP Gateway is ready on 127.0.0.1:$IILP_GATEWAY_PORT"
    else
        fail "Gateway readiness failed; inspect $LOG/gateway.log"
    fi
}

worker_heartbeat_check() {
    (cd "$GATEWAY_DIR" && "$PY" - <<'PYWORKER'
import os
from datetime import datetime, timezone
import app
worker_id = os.getenv("IILP_WORKER_ID", "")
if not worker_id:
    raise SystemExit(1)
with app.connect_db() as conn:
    row = conn.execute(
        "SELECT status, last_seen_at FROM worker_heartbeats WHERE worker_id = ?",
        (worker_id,),
    ).fetchone()
if row is None or row["status"] != "running":
    raise SystemExit(1)
last_seen = datetime.fromisoformat(row["last_seen_at"])
if last_seen.tzinfo is None:
    last_seen = last_seen.replace(tzinfo=timezone.utc)
if (datetime.now(timezone.utc) - last_seen).total_seconds() > 45:
    raise SystemExit(1)
PYWORKER
    )
}

health_check() {
    load_env
    local port="$IILP_GATEWAY_PORT" failures=0
    if curl -fsS --max-time 3 "http://127.0.0.1:$port/health" >/dev/null; then
        log "HEALTHY: gateway liveness"
    else
        log "UNHEALTHY: gateway liveness"
        failures=$((failures + 1))
    fi
    if curl -fsS --max-time 3 "http://127.0.0.1:$port/ready"; then
        printf '\n'
        log "HEALTHY: gateway database readiness"
    else
        log "UNHEALTHY: gateway database readiness"
        failures=$((failures + 1))
    fi
    for name in gateway delivery-worker alert-dispatcher; do
        if service_running "$name"; then
            log "RUNNING: $name supervisor PID $(cat "$STATE/$name.pid")"
        else
            log "STOPPED: $name"
        fi
    done
    if service_running delivery-worker; then
        if worker_heartbeat_check; then
            log "HEALTHY: delivery-worker database heartbeat"
        else
            log "UNHEALTHY: delivery-worker heartbeat missing or stale"
            failures=$((failures + 1))
        fi
    fi
    return "$((failures > 0))"
}

case "${1:-status}" in
    __run)
        shift
        name="$1"; cwd="$2"; shift 2
        run_supervised "$name" "$cwd" "$@"
        ;;
    start)
        start_all
        ;;
    stop)
        stop_service alert-dispatcher
        stop_service delivery-worker
        stop_service gateway
        ;;
    restart)
        "$SCRIPT" stop
        sleep 2
        "$SCRIPT" start
        ;;
    status)
        load_env
        for name in gateway delivery-worker alert-dispatcher; do
            if service_running "$name"; then
                printf '[RUNNING] %s PID=%s\n' "$name" "$(cat "$STATE/$name.pid")"
            else
                printf '[STOPPED] %s\n' "$name"
            fi
        done
        curl -fsS --max-time 3 "http://127.0.0.1:$IILP_GATEWAY_PORT/ready" || true
        printf '\n'
        ;;
    health)
        health_check
        ;;
    logs)
        mkdir -p "$LOG"
        touch "$LOG/gateway.log" "$LOG/delivery-worker.log" "$LOG/alert-dispatcher.log"
        tail -n 80 -f "$LOG/gateway.log" "$LOG/delivery-worker.log" "$LOG/alert-dispatcher.log"
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status|health|logs}"
        exit 2
        ;;
esac
