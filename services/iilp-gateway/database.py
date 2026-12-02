"""Database backends for the IILP Gateway.

SQLite is retained for local development. PostgreSQL is selected with
IILP_DATABASE_URL and uses psycopg 3 with dict rows and transactional DDL.
"""
from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from typing import Iterator

DATABASE_URL = os.getenv("IILP_DATABASE_URL", "").strip()
IS_POSTGRES = DATABASE_URL.startswith(("postgres://", "postgresql://", "postgresql+psycopg://"))

try:
    import psycopg
    from psycopg.rows import dict_row
    POSTGRES_INTEGRITY_ERRORS = (psycopg.IntegrityError,)
except ImportError:  # PostgreSQL driver is only required when PostgreSQL is selected.
    psycopg = None
    dict_row = None
    POSTGRES_INTEGRITY_ERRORS = ()

INTEGRITY_ERRORS = (sqlite3.IntegrityError,) + POSTGRES_INTEGRITY_ERRORS


def increment_usage(conn, partner_id: str, window_kind: str, window_start: str) -> int:
    """Atomically increment and return a partner usage counter across all replicas."""
    row = conn.execute(
        """INSERT INTO partner_usage(partner_id, window_kind, window_start, usage_count)
           VALUES (?, ?, ?, 1)
           ON CONFLICT(partner_id, window_kind, window_start)
           DO UPDATE SET usage_count = partner_usage.usage_count + 1
           RETURNING usage_count""",
        (partner_id, window_kind, window_start),
    ).fetchone()
    return int(row["usage_count"])


class PostgresConnection:
    """Small compatibility wrapper for the gateway's qmark-style SQL."""

    def __init__(self, connection):
        self.connection = connection

    def execute(self, query: str, params=()):
        return self.connection.execute(query.replace("?", "%s"), params)

    def close(self):
        self.connection.close()


@contextmanager
def connect_db(db_path: str) -> Iterator[object]:
    if IS_POSTGRES:
        if psycopg is None:
            raise RuntimeError(
                "IILP_DATABASE_URL selects PostgreSQL, but psycopg is not installed. "
                "Install the gateway requirements."
            )
        url = DATABASE_URL.replace("postgres://", "postgresql://", 1)
        url = url.replace("postgresql+psycopg://", "postgresql://", 1)
        with psycopg.connect(url, row_factory=dict_row, connect_timeout=10) as raw:
            yield PostgresConnection(raw)
        return

    conn = sqlite3.connect(db_path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()



def _record_schema_baseline(conn) -> None:
    """Record the existing gateway schema as migration version 1.

    The schema bootstrap above remains idempotent for legacy installations.
    Version 1 is an adoption marker, not a claim that historical DDL was
    replayed as a migration. Future schema changes must be added as ordered
    migrations and recorded only after their upgrade function succeeds.
    """
    if IS_POSTGRES:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )"""
        )
        columns = {row["column_name"] for row in conn.execute(
            """SELECT column_name FROM information_schema.columns
               WHERE table_schema = current_schema() AND table_name = 'schema_migrations'"""
        ).fetchall()}
        if "name" not in columns:
            conn.execute("ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS name TEXT")
        conn.execute(
            "UPDATE schema_migrations SET name = 'baseline_existing_schema' WHERE version = 1 AND name IS NULL"
        )
        conn.execute(
            """INSERT INTO schema_migrations(version, name)
               VALUES (?, ?) ON CONFLICT(version) DO NOTHING""",
            (1, "baseline_existing_schema"),
        )
    else:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )"""
        )
        conn.execute(
            """INSERT OR IGNORE INTO schema_migrations(version, name)
               VALUES (?, ?)""",
            (1, "baseline_existing_schema"),
        )



def _migration_add_delivery_job_lease(conn) -> None:
    """Add explicit outbox lease expiry and preserve in-flight legacy jobs."""
    if IS_POSTGRES:
        columns = {row["column_name"] for row in conn.execute(
            """SELECT column_name FROM information_schema.columns
               WHERE table_schema = current_schema() AND table_name = 'delivery_jobs'"""
        ).fetchall()}
    else:
        columns = {row["name"] for row in conn.execute(
            "PRAGMA table_info(delivery_jobs)"
        ).fetchall()}
    if "lease_expires_at" not in columns:
        conn.execute("ALTER TABLE delivery_jobs ADD COLUMN lease_expires_at TEXT")
    conn.execute(
        """UPDATE delivery_jobs SET lease_expires_at = updated_at
           WHERE status = 'processing' AND lease_expires_at IS NULL"""
    )


def _migration_add_delivery_job_fencing(conn) -> None:
    """Add a per-claim token so expired workers cannot overwrite newer claims."""
    if IS_POSTGRES:
        columns = {row["column_name"] for row in conn.execute(
            """SELECT column_name FROM information_schema.columns
               WHERE table_schema = current_schema() AND table_name = 'delivery_jobs'"""
        ).fetchall()}
    else:
        columns = {row["name"] for row in conn.execute(
            "PRAGMA table_info(delivery_jobs)"
        ).fetchall()}
    if "lease_token" not in columns:
        conn.execute("ALTER TABLE delivery_jobs ADD COLUMN lease_token TEXT")
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_delivery_jobs_lease
           ON delivery_jobs(status, lease_expires_at, id)"""
    )


def _migration_add_worker_heartbeats(conn) -> None:
    """Persist worker liveness for operator monitoring."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS worker_heartbeats (
            worker_id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('running','stopping','stopped')),
            started_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL
        )"""
    )


def _migration_add_partner_destination_policies(conn) -> None:
    """Create partner-scoped destination and message-type authorization policies."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS partner_destinations (
            partner_id TEXT NOT NULL REFERENCES partners(partner_id) ON DELETE CASCADE,
            destination_key TEXT NOT NULL,
            allowed_message_types TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY(partner_id, destination_key)
        )"""
    )


def _migration_add_service_registry(conn) -> None:
    """Create the governed logical service registry; registrations begin pending."""
    id_column = "BIGSERIAL PRIMARY KEY" if IS_POSTGRES else "INTEGER PRIMARY KEY AUTOINCREMENT"
    conn.execute(
        f"""CREATE TABLE IF NOT EXISTS iilp_services (
            id {id_column},
            service_id TEXT NOT NULL UNIQUE,
            logical_address TEXT NOT NULL UNIQUE,
            partner_id TEXT NOT NULL REFERENCES partners(partner_id) ON DELETE CASCADE,
            service_name TEXT NOT NULL,
            service_type TEXT NOT NULL,
            protocol_versions TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('pending','active','suspended','retired')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            verified_at TEXT,
            verified_by TEXT
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_iilp_services_partner_status ON iilp_services(partner_id, status)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_iilp_services_address_status ON iilp_services(logical_address, status)"
    )


def _migration_add_alert_notification_outbox(conn) -> None:
    """Persist alert lifecycle transitions and deduplicated notification jobs."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS operations_alert_states (
            alert_code TEXT PRIMARY KEY,
            severity TEXT NOT NULL,
            message TEXT NOT NULL,
            active INTEGER NOT NULL CHECK(active IN (0,1)),
            transition_version INTEGER NOT NULL,
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            resolved_at TEXT
        )"""
    )
    id_column = "BIGSERIAL PRIMARY KEY" if IS_POSTGRES else "INTEGER PRIMARY KEY AUTOINCREMENT"
    conn.execute(
        f"""CREATE TABLE IF NOT EXISTS alert_notification_jobs (
            id {id_column},
            alert_code TEXT NOT NULL REFERENCES operations_alert_states(alert_code),
            transition_version INTEGER NOT NULL,
            event_type TEXT NOT NULL CHECK(event_type IN ('firing','resolved')),
            channel TEXT NOT NULL CHECK(channel IN ('webhook','email')),
            payload_json TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('pending','processing','delivered','failed')),
            attempt_count INTEGER NOT NULL DEFAULT 0,
            available_at TEXT NOT NULL,
            lease_expires_at TEXT,
            lease_token TEXT,
            last_error TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(alert_code, transition_version, channel)
        )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_alert_notification_ready
           ON alert_notification_jobs(status, available_at, id)"""
    )


def _migration_add_infilink_alert_receiver(conn) -> None:
    """Persist authenticated inbound alert webhook receipts and replay guards."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS alert_webhook_receipts (
            idempotency_key TEXT PRIMARY KEY,
            nonce TEXT NOT NULL UNIQUE,
            payload_hash TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            received_at TEXT NOT NULL
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_alert_webhook_received ON alert_webhook_receipts(received_at DESC)"
    )


def _migration_add_gateway_federation(conn) -> None:
    """Persist operator-governed gateway peers and independent replay protection."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS federation_peers (
            gateway_id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('pending','active','revoked')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            activated_at TEXT,
            revoked_at TEXT
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS federation_nonces (
            gateway_id TEXT NOT NULL REFERENCES federation_peers(gateway_id) ON DELETE CASCADE,
            nonce TEXT NOT NULL,
            request_timestamp BIGINT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY(gateway_id, nonce)
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_federation_peers_status ON federation_peers(status, created_at)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_federation_nonces_timestamp ON federation_nonces(request_timestamp)"
    )


def _migration_add_federation_inbox(conn) -> None:
    """Persist authenticated inter-gateway messages with durable deduplication."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS federation_inbox (
            id TEXT PRIMARY KEY,
            source_gateway_id TEXT NOT NULL REFERENCES federation_peers(gateway_id),
            message_id TEXT NOT NULL,
            partner_id TEXT NOT NULL,
            message_type TEXT NOT NULL,
            message_timestamp TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            received_at TEXT NOT NULL,
            UNIQUE(source_gateway_id, message_id)
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_federation_inbox_received ON federation_inbox(received_at)"
    )


def _migration_add_governed_service_routes(conn) -> None:
    """Add operator-governed logical-service route bindings."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS iilp_service_routes (
            service_id TEXT PRIMARY KEY REFERENCES iilp_services(service_id) ON DELETE CASCADE,
            target_gateway_id TEXT REFERENCES federation_peers(gateway_id),
            destination_key TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('pending','active','suspended')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            activated_at TEXT,
            activated_by TEXT
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_iilp_service_routes_status ON iilp_service_routes(status, target_gateway_id)"
    )


def _migration_add_message_route_metadata(conn) -> None:
    """Persist the logical route selected when an authenticated message is accepted."""
    if IS_POSTGRES:
        message_columns = {row["column_name"] for row in conn.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='messages'"
        ).fetchall()}
        inbox_columns = {row["column_name"] for row in conn.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='federation_inbox'"
        ).fetchall()}
    else:
        message_columns = {row["name"] for row in conn.execute("PRAGMA table_info(messages)").fetchall()}
        inbox_columns = {row["name"] for row in conn.execute("PRAGMA table_info(federation_inbox)").fetchall()}
    if "logical_address" not in message_columns:
        conn.execute("ALTER TABLE messages ADD COLUMN logical_address TEXT")
    if "route_kind" not in message_columns:
        conn.execute("ALTER TABLE messages ADD COLUMN route_kind TEXT NOT NULL DEFAULT 'local' CHECK(route_kind IN ('local','federated'))")
    if "logical_address" not in inbox_columns:
        conn.execute("ALTER TABLE federation_inbox ADD COLUMN logical_address TEXT")



def _migration_add_signed_global_registry(conn) -> None:
    """Persist versioned Ed25519-signed naming records and lifecycle state."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS iilp_registry_records (
            service_id TEXT PRIMARY KEY REFERENCES iilp_services(service_id) ON DELETE RESTRICT,
            canonical_address TEXT NOT NULL UNIQUE,
            record_version INTEGER NOT NULL CHECK(record_version >= 1),
            status TEXT NOT NULL CHECK(status IN ('active','suspended','revoked')),
            record_json TEXT NOT NULL,
            signature TEXT NOT NULL,
            key_id TEXT NOT NULL,
            public_key TEXT NOT NULL,
            issued_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_iilp_registry_expiry ON iilp_registry_records(status, expires_at)"
    )

def _migration_add_federation_peer_probes(conn) -> None:
    """Persist authenticated outbound federation health-check results."""
    if IS_POSTGRES:
        columns = {row["column_name"] for row in conn.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='federation_peers'"
        ).fetchall()}
    else:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(federation_peers)").fetchall()}
    additions = {
        "last_probe_at": "TEXT",
        "last_probe_status": "TEXT",
        "last_probe_latency_ms": "DOUBLE PRECISION" if IS_POSTGRES else "REAL",
    }
    for name, sql_type in additions.items():
        if name not in columns:
            conn.execute(f"ALTER TABLE federation_peers ADD COLUMN {name} {sql_type}")


def _migration_add_federation_peer_liveness(conn) -> None:
    """Track last authenticated contact from each trusted federation peer."""
    if IS_POSTGRES:
        columns = {row["column_name"] for row in conn.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='federation_peers'"
        ).fetchall()}
    else:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(federation_peers)").fetchall()}
    if "last_seen_at" not in columns:
        conn.execute("ALTER TABLE federation_peers ADD COLUMN last_seen_at TEXT")


# Ordered forward-only migrations. Never edit an already released migration;
# add a new version for every subsequent schema change.
MIGRATIONS = (
    (2, "delivery_job_explicit_lease", _migration_add_delivery_job_lease),
    (3, "delivery_job_claim_fencing", _migration_add_delivery_job_fencing),
    (4, "worker_heartbeat_registry", _migration_add_worker_heartbeats),
    (5, "partner_destination_authorization", _migration_add_partner_destination_policies),
    (6, "alert_notification_outbox", _migration_add_alert_notification_outbox),
    (7, "governed_iilp_service_registry", _migration_add_service_registry),
    (8, "governed_gateway_federation", _migration_add_gateway_federation),
    (9, "durable_federation_message_inbox", _migration_add_federation_inbox),
    (10, "governed_logical_service_routes", _migration_add_governed_service_routes),
    (11, "message_logical_route_metadata", _migration_add_message_route_metadata),
    (12, "infilink_authenticated_alert_webhook_receiver", _migration_add_infilink_alert_receiver),
    (13, "signed_global_naming_registry", _migration_add_signed_global_registry),
    (14, "federation_peer_authenticated_liveness", _migration_add_federation_peer_liveness),
    (15, "federation_peer_outbound_health_probes", _migration_add_federation_peer_probes),
)


def apply_migrations(conn, migrations=None) -> int:
    """Apply pending migrations atomically and return the current schema version."""
    migrations = tuple(MIGRATIONS if migrations is None else migrations)
    versions = [item[0] for item in migrations]
    if versions != sorted(set(versions)):
        raise ValueError("Migration versions must be unique and strictly increasing")

    if IS_POSTGRES:
        # Transaction-scoped lock serializes startup migrations across replicas.
        conn.execute("SELECT pg_advisory_xact_lock(?)", (814731902614,))
    else:
        # The caller commits bootstrap DDL first; this obtains the SQLite writer lock.
        conn.execute("BEGIN IMMEDIATE")

    row = conn.execute("SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations").fetchone()
    current = int(row["version"])
    applied_versions = {
        int(item["version"])
        for item in conn.execute("SELECT version FROM schema_migrations").fetchall()
    }
    for version in versions:
        if version <= current and version not in applied_versions:
            raise RuntimeError(f"Missing migration {version}; refusing to continue")
    if migrations and current > migrations[-1][0]:
        raise RuntimeError(
            f"Database schema version {current} is newer than this gateway supports"
        )

    for version, name, upgrade in migrations:
        if version <= current:
            continue
        if version != current + 1:
            raise RuntimeError(
                f"Missing migration {current + 1}; refusing to apply version {version}"
            )
        upgrade(conn)
        conn.execute(
            "INSERT INTO schema_migrations(version, name) VALUES (?, ?)",
            (version, name),
        )
        current = version
    return current


def init_db(db_path: str) -> None:
    if not IS_POSTGRES:
        with connect_db(db_path) as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript("""
            BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS partners (
                partner_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active','revoked')),
                created_at TEXT NOT NULL,
                revoked_at TEXT,
                rate_limit_per_minute INTEGER NOT NULL DEFAULT 60,
                daily_quota INTEGER NOT NULL DEFAULT 10000
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                partner_id TEXT NOT NULL REFERENCES partners(partner_id),
                message_id TEXT NOT NULL,
                destination TEXT NOT NULL,
                message_type TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                received_at TEXT NOT NULL,
                UNIQUE(partner_id, message_id)
            );
            CREATE INDEX IF NOT EXISTS idx_messages_partner_received
                ON messages(partner_id, received_at DESC);
            CREATE TABLE IF NOT EXISTS delivery_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                partner_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending','processing','delivered','failed')),
                attempt_count INTEGER NOT NULL DEFAULT 0,
                available_at TEXT NOT NULL,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(partner_id, message_id),
                FOREIGN KEY(partner_id, message_id) REFERENCES messages(partner_id, message_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_delivery_jobs_ready
                ON delivery_jobs(status, available_at, id);
            CREATE TABLE IF NOT EXISTS request_nonces (
                partner_id TEXT NOT NULL REFERENCES partners(partner_id) ON DELETE CASCADE,
                nonce TEXT NOT NULL,
                request_timestamp INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY(partner_id, nonce)
            );
            CREATE TABLE IF NOT EXISTS partner_usage (
                partner_id TEXT NOT NULL REFERENCES partners(partner_id) ON DELETE CASCADE,
                window_kind TEXT NOT NULL CHECK(window_kind IN ('minute','day')),
                window_start TEXT NOT NULL,
                usage_count INTEGER NOT NULL CHECK(usage_count > 0),
                PRIMARY KEY(partner_id, window_kind, window_start)
            );
            CREATE INDEX IF NOT EXISTS idx_partner_usage_window
                ON partner_usage(window_kind, window_start);
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                partner_id TEXT,
                event_type TEXT NOT NULL,
                outcome TEXT NOT NULL,
                detail TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);
            """)
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(partners)")}
            if "rate_limit_per_minute" not in columns:
                conn.execute("ALTER TABLE partners ADD COLUMN rate_limit_per_minute INTEGER NOT NULL DEFAULT 60")
            if "daily_quota" not in columns:
                conn.execute("ALTER TABLE partners ADD COLUMN daily_quota INTEGER NOT NULL DEFAULT 10000")
            _record_schema_baseline(conn)
            conn.commit()
            apply_migrations(conn)
        return

    if psycopg is None:
        raise RuntimeError("Install psycopg[binary] to use PostgreSQL.")
    with connect_db(db_path) as conn:
        statements = [
            """CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS partners (
                partner_id TEXT PRIMARY KEY, display_name TEXT NOT NULL,
                token_hash TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('active','revoked')),
                created_at TEXT NOT NULL, revoked_at TEXT,
                rate_limit_per_minute INTEGER NOT NULL DEFAULT 60,
                daily_quota INTEGER NOT NULL DEFAULT 10000
            )""",
            """CREATE TABLE IF NOT EXISTS messages (
                id BIGSERIAL PRIMARY KEY, partner_id TEXT NOT NULL REFERENCES partners(partner_id),
                message_id TEXT NOT NULL, destination TEXT NOT NULL, message_type TEXT NOT NULL,
                timestamp TEXT NOT NULL, payload_json TEXT NOT NULL, received_at TEXT NOT NULL,
                UNIQUE(partner_id, message_id)
            )""",
            """CREATE TABLE IF NOT EXISTS delivery_jobs (
                id BIGSERIAL PRIMARY KEY, partner_id TEXT NOT NULL, message_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('pending','processing','delivered','failed')),
                attempt_count INTEGER NOT NULL DEFAULT 0, available_at TEXT NOT NULL,
                last_error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                UNIQUE(partner_id, message_id),
                FOREIGN KEY(partner_id, message_id)
                    REFERENCES messages(partner_id, message_id) ON DELETE CASCADE
            )""",
            """CREATE TABLE IF NOT EXISTS request_nonces (
                partner_id TEXT NOT NULL REFERENCES partners(partner_id) ON DELETE CASCADE,
                nonce TEXT NOT NULL, request_timestamp BIGINT NOT NULL, created_at TEXT NOT NULL,
                PRIMARY KEY(partner_id, nonce)
            )""",
            """CREATE TABLE IF NOT EXISTS partner_usage (
                partner_id TEXT NOT NULL REFERENCES partners(partner_id) ON DELETE CASCADE,
                window_kind TEXT NOT NULL CHECK(window_kind IN ('minute','day')),
                window_start TEXT NOT NULL, usage_count BIGINT NOT NULL CHECK(usage_count > 0),
                PRIMARY KEY(partner_id, window_kind, window_start)
            )""",
            "CREATE INDEX IF NOT EXISTS idx_partner_usage_window ON partner_usage(window_kind, window_start)",
            """CREATE TABLE IF NOT EXISTS audit_events (
                id BIGSERIAL PRIMARY KEY, partner_id TEXT, event_type TEXT NOT NULL,
                outcome TEXT NOT NULL, detail TEXT NOT NULL, created_at TEXT NOT NULL
            )""",
            "CREATE INDEX IF NOT EXISTS idx_messages_partner_received ON messages(partner_id, received_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_delivery_jobs_ready ON delivery_jobs(status, available_at, id)",
            "CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC)",
        ]
        for statement in statements:
            conn.execute(statement)
        _record_schema_baseline(conn)
        apply_migrations(conn)

[executed on device: localhost (dfbff9dd-c15f-4bca-9fe4-128c289bd343)]