
#!/usr/bin/env bash
#
# INFILINK LOCAL SERVER CONTROL
# Android / Termux / Debian 13 PRoot
#
# Services:
#   PostgreSQL 17
#   Keycloak 26.8.2
#   INFILINK API
#   IILP Gateway
#   INFILINK SENTINEL
#   Nginx reverse proxy
#
# Usage:
#   ./infilink-server.sh start
#   ./infilink-server.sh status
#   ./infilink-server.sh restart
#   ./infilink-server.sh stop
#   ./infilink-server.sh logs
#

set -Eeuo pipefail

# ---------------- CONFIGURATION ----------------

ROOT="/root/INFILINK-production"
STATE="$ROOT/runtime"
LOG="$ROOT/logs"

WEB_DIR="${WEB_DIR:-$ROOT/apps/web}"
WEB_PORT=3000

GATEWAY_DIR="${GATEWAY_DIR:-$ROOT/services/iilp-gateway}"
GATEWAY_MODULE="${GATEWAY_MODULE:-app:app}"
GATEWAY_PORT=8100

SENTINEL_DIR="${SENTINEL_DIR:-$ROOT/services/sentinel}"
SENTINEL_MODULE="${SENTINEL_MODULE:-main:app}"
SENTINEL_PORT=8200

NGINX_PORT=8080
KC_PORT=8081

KEYCLOAK_HOME="${KEYCLOAK_HOME:-/root/opt/keycloak-26.8.2}"
PG_VERSION=17
PG_CLUSTER=main
PG_PORT=55433

PYTHON="${PYTHON:-python3}"
UVICORN="${UVICORN:-uvicorn}"

# ---------------- INITIALIZATION ----------------

mkdir -p "$STATE" "$LOG"

if [[ $EUID -ne 0 ]]; then
    echo "Run this program as root inside Debian PRoot."
    exit 1
fi

log() {
    echo "[$(date '+%F %T')] $*"
}

fail() {
    log "ERROR: $*"
    return 1
}

is_running() {
    local name="$1"
    local pidfile="$STATE/$name.pid"

    [[ -f "$pidfile" ]] || return 1

    local pid
    pid=$(cat "$pidfile")

    kill -0 "$pid" 2>/dev/null
}

# ---------------- PROCESS MANAGEMENT ----------------

start_process() {
    local name="$1"
    shift

    local pidfile="$STATE/$name.pid"
    local logfile="$LOG/$name.log"

    if is_running "$name"; then
        log "$name already running."
        return 0
    fi

    rm -f "$pidfile"

    log "Starting $name..."

    nohup "$@" >> "$logfile" 2>&1 </dev/null &

    local pid=$!
    echo "$pid" > "$pidfile"

    sleep 2

    if kill -0 "$pid" 2>/dev/null; then
        log "$name started. PID=$pid"
    else
        rm -f "$pidfile"
        fail "$name failed. Inspect $logfile"
    fi
}

stop_process() {
    local name="$1"
    local pidfile="$STATE/$name.pid"

    if ! is_running "$name"; then
        rm -f "$pidfile"
        log "$name is not running."
        return 0
    fi

    local pid
    pid=$(cat "$pidfile")

    log "Stopping $name PID=$pid"

    kill -TERM "$pid" 2>/dev/null || true

    for _ in $(seq 1 10); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done

    if kill -0 "$pid" 2>/dev/null; then
        kill -KILL "$pid" 2>/dev/null || true
    fi

    rm -f "$pidfile"
}

# ---------------- DATABASE ----------------

start_database() {
    if command -v pg_isready >/dev/null 2>&1 && pg_isready -h 127.0.0.1 -p "$PG_PORT" >/dev/null 2>&1; then
        log "PostgreSQL is already accepting connections on 127.0.0.1:$PG_PORT."
        return 0
    fi
    if command -v pg_lsclusters >/dev/null 2>&1; then
        if pg_lsclusters | grep -q "^$PG_VERSION[[:space:]]\+$PG_CLUSTER"; then
            if pg_ctlcluster "$PG_VERSION" "$PG_CLUSTER" start; then
                log "PostgreSQL cluster started or already running."
            else
                log "PostgreSQL startup failed. Check cluster configuration."
            fi
        else
            log "PostgreSQL cluster $PG_VERSION/$PG_CLUSTER not found."
        fi
    else
        log "PostgreSQL cluster utilities unavailable."
    fi
}

# ---------------- WEB CONTROL PLANE ----------------

start_web() {
    if [[ ! -x "$WEB_DIR/node_modules/.bin/next" || ! -f "$WEB_DIR/.next/BUILD_ID" ]]; then
        log "Web control plane is not built. Run npm install and npm run build in $WEB_DIR."
        return 0
    fi
    if ! command -v npm >/dev/null 2>&1; then
        log "npm is unavailable; cannot start the web control plane."
        return 0
    fi
    (
        cd "$WEB_DIR"
        # Local development only: PostgreSQL HBA trusts this dedicated role on loopback.
        # Production deployments must replace this with SCRAM or certificate authentication.
        export DATABASE_URL="postgresql://infilink_web@127.0.0.1:$PG_PORT/infilink?sslmode=disable"
        start_process web "$WEB_DIR/node_modules/.bin/next" start --hostname 127.0.0.1 --port "$WEB_PORT"
    )
}

# ---------------- PYTHON SERVICES ----------------

start_uvicorn() {
    local name="$1"
    local directory="$2"
    local module="$3"
    local port="$4"

    if [[ ! -d "$directory" ]]; then
        log "$name directory missing: $directory"
        return 0
    fi

    if [[ ! -f "$directory/${module%%:*}.py" ]] &&
       [[ ! -d "$directory/${module%%:*}" ]]; then
        log "$name module not found: $module in $directory"
        return 0
    fi

    local python_bin="$PYTHON"
    local uvicorn_bin="$UVICORN"

    if [[ -x "$directory/.venv/bin/python" ]]; then
        python_bin="$directory/.venv/bin/python"
        uvicorn_bin="$directory/.venv/bin/uvicorn"
    fi

    if ! command -v "$python_bin" >/dev/null 2>&1 &&
       [[ ! -x "$python_bin" ]]; then
        log "Python unavailable for $name."
        return 0
    fi

    if [[ "$uvicorn_bin" == */* && ! -x "$uvicorn_bin" ]]; then
        log "Uvicorn not installed in $directory/.venv."
        return 0
    fi

    (
        cd "$directory"
        start_process "$name" "$uvicorn_bin" "$module" \
            --host 127.0.0.1 --port "$port"
    )
}

# ---------------- SENTINEL SUPERVISOR ----------------

start_sentinel() {
    local python_bin="$PYTHON"
    [[ -x "$SENTINEL_DIR/.venv/bin/python" ]] && python_bin="$SENTINEL_DIR/.venv/bin/python"
    if [[ ! -d "$SENTINEL_DIR/sentinel" ]]; then
        log "Sentinel package missing: $SENTINEL_DIR/sentinel"
        return 0
    fi
    (
        cd "$SENTINEL_DIR"
        start_process sentinel env SENTINEL_PORT="$SENTINEL_PORT" "$python_bin" -m sentinel
        start_process sentinel-supervisor "$python_bin" -m sentinel.supervisor --config "$SENTINEL_DIR/supervisor.json"
    )
}

# ---------------- KEYCLOAK ----------------

start_keycloak() {
    local kc="$KEYCLOAK_HOME/bin/kc.sh"

    if [[ ! -x "$kc" ]]; then
        log "Keycloak not found: $kc"
        return 0
    fi

    if curl -fsS "http://127.0.0.1:$KC_PORT/realms/infilink/.well-known/openid-configuration" \
        >/dev/null 2>&1; then
        log "Keycloak already responding on port $KC_PORT."
        return 0
    fi

    start_process keycloak "$kc" start-dev \
        --http-enabled=true \
        --http-host=127.0.0.1 \
        --http-port="$KC_PORT"
}

# ---------------- NGINX ----------------

configure_nginx() {
    command -v nginx >/dev/null 2>&1 || {
        log "Nginx is not installed."
        return 1
    }

    mkdir -p /etc/nginx/conf.d

    cat > /etc/nginx/conf.d/infilink-local.conf <<EOF
server {
    listen 127.0.0.1:$NGINX_PORT;
    server_name localhost;

    client_max_body_size 20m;

    location = /health {
        proxy_pass http://127.0.0.1:$WEB_PORT/api/health;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
    }

    location /api/ {
        proxy_pass http://127.0.0.1:$WEB_PORT;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }

    location /iilp/ {
        proxy_pass http://127.0.0.1:$GATEWAY_PORT/;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
    }

    location /sentinel/ {
        proxy_pass http://127.0.0.1:$SENTINEL_PORT/;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
    }

    location / {
        proxy_pass http://127.0.0.1:$WEB_PORT;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
    }
}
EOF

    nginx -t || return 1

    if pgrep -x nginx >/dev/null 2>&1; then
        nginx -s reload
    else
        nginx
    fi

    log "Nginx configured on 127.0.0.1:$NGINX_PORT"
}

# ---------------- SENTINEL MONITORING ----------------

sentinel_check() {
    local failures=0

    for item in \
        "WEB:$WEB_PORT/api/health" \
        "IILP:$GATEWAY_PORT/health" \
        "SENTINEL:$SENTINEL_PORT/health"
    do
        local name="${item%%:*}"
        local endpoint="${item#*:}"

        if curl -fsS --max-time 3 \
            "http://127.0.0.1:$endpoint" >/dev/null 2>&1; then
            log "HEALTHY: $name"
        else
            log "UNHEALTHY: $name"
            failures=$((failures + 1))
        fi
    done

    if curl -fsS --max-time 3 \
        "http://127.0.0.1:$NGINX_PORT/health" >/dev/null 2>&1; then
        log "HEALTHY: NGINX"
    else
        log "UNHEALTHY: NGINX"
        failures=$((failures + 1))
    fi

    if command -v pg_isready >/dev/null 2>&1 &&
       pg_isready -h 127.0.0.1 -p "$PG_PORT" >/dev/null 2>&1; then
        log "HEALTHY: POSTGRESQL"
    else
        log "UNHEALTHY: POSTGRESQL"
        failures=$((failures + 1))
    fi

    return "$((failures > 0))"
}

# ---------------- SERVICE STATUS ----------------

show_status() {
    echo
    echo "=================================="
    echo "       INFILINK SERVER STATUS"
    echo "=================================="

    for name in web iilp sentinel sentinel-supervisor keycloak; do
        if is_running "$name"; then
            echo "[RUNNING] $name"
        else
            echo "[STOPPED] $name"
        fi
    done

    pgrep -x nginx >/dev/null 2>&1 &&
        echo "[RUNNING] nginx" ||
        echo "[STOPPED] nginx"

    pg_isready -h 127.0.0.1 -p "$PG_PORT" >/dev/null 2>&1 &&
        echo "[RUNNING] PostgreSQL" ||
        echo "[STOPPED] PostgreSQL"

    echo
    echo "Application: http://127.0.0.1:$NGINX_PORT"
    echo "Web direct:  http://127.0.0.1:$WEB_PORT"
    echo "API health:  http://127.0.0.1:$NGINX_PORT/health"
    echo "IILP:        http://127.0.0.1:$NGINX_PORT/iilp/"
    echo "Sentinel:    http://127.0.0.1:$NGINX_PORT/sentinel/"
    echo "Keycloak:    http://127.0.0.1:$KC_PORT"
    echo
}

# ---------------- START ALL ----------------

start_all() {
    log "Initializing INFILINK infrastructure..."

    start_database

    start_keycloak

    start_web

    start_uvicorn iilp "$GATEWAY_DIR" "$GATEWAY_MODULE" "$GATEWAY_PORT"

    start_sentinel

    configure_nginx

    log "Initial health verification:"
    sentinel_check || true

    show_status
}

# ---------------- STOP ALL ----------------

stop_all() {
    log "Stopping INFILINK..."

    # Stop reverse proxy first.
    if pgrep -x nginx >/dev/null 2>&1; then
        nginx -s quit || true
    fi

    stop_process sentinel-supervisor
    stop_process sentinel
    stop_process iilp
    stop_process web
    stop_process keycloak

    if command -v pg_ctlcluster >/dev/null 2>&1; then
        pg_ctlcluster "$PG_VERSION" "$PG_CLUSTER" stop || true
    fi

    log "INFILINK shutdown sequence completed."
}

# ---------------- COMMAND INTERFACE ----------------

case "${1:-start}" in

    start)
        start_all
        ;;

    stop)
        stop_all
        ;;

    restart)
        stop_all
        sleep 2
        start_all
        ;;

    status)
        show_status
        sentinel_check || true
        ;;

    health)
        sentinel_check
        ;;

    logs)
        tail -n 80 -f "$LOG"/*.log
        ;;

    *)
        echo "Usage: $0 {start|stop|restart|status|health|logs}"
        exit 1
        ;;

esac
