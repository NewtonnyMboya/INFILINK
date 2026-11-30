"""PostgreSQL integration tests for the IILP gateway database.

Set IILP_TEST_POSTGRES_URL to a disposable PostgreSQL database to run these.
The regular SQLite test suite skips this module's tests when it is unset.
"""
from concurrent.futures import ThreadPoolExecutor
import os
import uuid

import pytest

import database


POSTGRES_URL = os.getenv("IILP_TEST_POSTGRES_URL", "").strip()


@pytest.fixture
def postgres_db(monkeypatch):
    if not POSTGRES_URL:
        pytest.skip("IILP_TEST_POSTGRES_URL is not configured")
    if database.psycopg is None:
        pytest.skip("psycopg is not installed")
    monkeypatch.setattr(database, "DATABASE_URL", POSTGRES_URL)
    monkeypatch.setattr(database, "IS_POSTGRES", True)
    database.init_db("unused-postgres-path")
    partner_id = "pg-test-" + uuid.uuid4().hex[:24]
    with database.connect_db("unused-postgres-path") as conn:
        conn.execute(
            """INSERT INTO partners
               (partner_id, display_name, token_hash, status, created_at)
               VALUES (?, ?, ?, 'active', ?)""",
            (partner_id, "PostgreSQL integration test", uuid.uuid4().hex, "2026-01-01T00:00:00+00:00"),
        )
    try:
        yield partner_id
    finally:
        with database.connect_db("unused-postgres-path") as conn:
            conn.execute("DELETE FROM partners WHERE partner_id = ?", (partner_id,))


def test_postgres_schema_bootstrap_and_usage_upsert(postgres_db):
    with database.connect_db("unused-postgres-path") as conn:
        first = database.increment_usage(conn, postgres_db, "minute", "integration-window")
        second = database.increment_usage(conn, postgres_db, "minute", "integration-window")
        row = conn.execute(
            """SELECT usage_count FROM partner_usage
               WHERE partner_id = ? AND window_kind = ? AND window_start = ?""",
            (postgres_db, "minute", "integration-window"),
        ).fetchone()
    assert (first, second, row["usage_count"]) == (1, 2, 2)


def test_postgres_usage_increment_rolls_back_with_transaction(postgres_db):
    with pytest.raises(RuntimeError, match="force rollback"):
        with database.connect_db("unused-postgres-path") as conn:
            database.increment_usage(conn, postgres_db, "day", "rollback-window")
            raise RuntimeError("force rollback")

    with database.connect_db("unused-postgres-path") as conn:
        row = conn.execute(
            """SELECT usage_count FROM partner_usage
               WHERE partner_id = ? AND window_kind = ? AND window_start = ?""",
            (postgres_db, "day", "rollback-window"),
        ).fetchone()
    assert row is None


def test_postgres_usage_counter_is_atomic_across_connections(postgres_db):
    def increment(_):
        with database.connect_db("unused-postgres-path") as conn:
            return database.increment_usage(conn, postgres_db, "minute", "concurrent-window")

    with ThreadPoolExecutor(max_workers=8) as pool:
        counts = list(pool.map(increment, range(32)))

    assert sorted(counts) == list(range(1, 33))
