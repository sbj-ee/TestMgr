"""Database access: connections, schema/migrations and small shared helpers."""
import os
import sqlite3

from flask import current_app, g, make_response, abort

STATUS_LABELS = {1: "Pass", 0: "Fail", None: "Pending"}

# child tables keyed by test_id, with the column each is listed in
_CHILD_TABLES = {
    "attachments": "created_at, id",
    "test_history": "changed_at DESC, id DESC",
    "test_comments": "created_at, id",
}


def connect(path):
    """Open a raw connection (rows as sqlite3.Row, foreign keys enforced)."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    # SQLite leaves FK enforcement (and ON DELETE CASCADE) off unless enabled per connection
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db():
    """Return the connection for the current request, opening it on first use."""
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(exc=None):
    """Close the request connection; uncommitted work is rolled back."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def fetch_or_404(sql, params, what):
    """Run a single-row query, aborting with '<what> not found' (404) if no row."""
    row = get_db().execute(sql, params).fetchone()
    if row is None:
        abort(make_response(f"{what} not found", 404))
    return row


def get_project_or_404(project_id):
    return fetch_or_404("SELECT * FROM projects WHERE id = ?", (project_id,), "Project")


def get_test_or_404(test_id):
    return fetch_or_404("SELECT * FROM tests WHERE id = ?", (test_id,), "Test")


def children_by_test(table, test_ids):
    """Fetch rows of a child table for many tests in one query, grouped by test_id."""
    order = _CHILD_TABLES[table]  # whitelist: table/order are never user input
    grouped = {tid: [] for tid in test_ids}
    if not test_ids:
        return grouped
    placeholders = ",".join("?" * len(test_ids))
    rows = get_db().execute(
        f"SELECT * FROM {table} WHERE test_id IN ({placeholders}) ORDER BY {order}",
        list(test_ids),
    ).fetchall()
    for row in rows:
        grouped[row["test_id"]].append(row)
    return grouped


def remove_attachment_files(where_sql, params):
    """Delete stored files for attachments whose test matches the given WHERE clause."""
    rows = get_db().execute(
        "SELECT a.stored_name FROM attachments a JOIN tests t ON a.test_id = t.id WHERE " + where_sql,
        params,
    ).fetchall()
    upload_dir = current_app.config["UPLOAD_DIR"]
    for row in rows:
        path = os.path.join(upload_dir, row["stored_name"])
        if os.path.exists(path):
            os.remove(path)


# Bump when the schema changes so workers on the current schema can skip migrations.
SCHEMA_VERSION = 3
MIGRATION_BUSY_TIMEOUT_MS = 30000


def _columns(conn, table):
    return [row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()]


def _add_column(conn, table, column, decl):
    """Add a column if missing. Returns True if this call added it.

    Table and column names are constants in this module, never user input.
    """
    if column in _columns(conn, table):
        return False
    try:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
    except sqlite3.OperationalError as exc:
        # another process applied it first (should not happen under the write lock)
        if "duplicate column name" in str(exc).lower():
            return False
        raise
    return True


def init_db(path):
    """Create tables and apply in-place migrations for older databases.

    Safe when several processes (e.g. gunicorn workers) start at the same time: all
    schema work runs in one BEGIN IMMEDIATE write transaction, and columns/tables are
    checked inside it, so only one process migrates and the others wait and then see
    the finished schema. PRAGMA user_version records the schema version.
    """
    conn = sqlite3.connect(path, timeout=MIGRATION_BUSY_TIMEOUT_MS / 1000)
    conn.row_factory = sqlite3.Row
    conn.isolation_level = None  # explicit transaction control
    try:
        conn.execute(f"PRAGMA busy_timeout = {MIGRATION_BUSY_TIMEOUT_MS}")
        if conn.execute("PRAGMA user_version").fetchone()[0] >= SCHEMA_VERSION:
            return
        conn.execute("BEGIN IMMEDIATE")
        try:
            if conn.execute("PRAGMA user_version").fetchone()[0] < SCHEMA_VERSION:
                _migrate(conn)
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def _migrate(conn):
    """Create tables and add missing columns. Runs inside the migration transaction."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # migrate: add is_admin if missing
    if _add_column(conn, "users", "is_admin", "INTEGER DEFAULT 0"):
        # promote the first user to admin
        first = conn.execute("SELECT id FROM users ORDER BY id LIMIT 1").fetchone()
        if first:
            conn.execute("UPDATE users SET is_admin = 1 WHERE id = ?", (first["id"],))
    conn.execute("""
        CREATE TABLE IF NOT EXISTS projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            archived INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # migrate: add archived if missing
    _add_column(conn, "projects", "archived", "INTEGER DEFAULT 0")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS tests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            description TEXT NOT NULL,
            steps TEXT NOT NULL,
            passed INTEGER DEFAULT NULL,
            output TEXT DEFAULT '',
            created_by TEXT DEFAULT '',
            executed_by TEXT DEFAULT '',
            executed_at TIMESTAMP DEFAULT NULL,
            sort_order INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS attachments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            test_id INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (test_id) REFERENCES tests(id) ON DELETE CASCADE
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS test_comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            test_id INTEGER NOT NULL,
            username TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (test_id) REFERENCES tests(id) ON DELETE CASCADE
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS test_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            test_id INTEGER NOT NULL,
            old_status TEXT,
            new_status TEXT,
            changed_by TEXT NOT NULL,
            changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (test_id) REFERENCES tests(id) ON DELETE CASCADE
        )
    """)
    # migrate: add created_by / executed_by if missing
    _add_column(conn, "tests", "created_by", "TEXT DEFAULT ''")
    _add_column(conn, "tests", "executed_by", "TEXT DEFAULT ''")
    _add_column(conn, "tests", "executed_at", "TIMESTAMP DEFAULT NULL")
    _add_column(conn, "tests", "notes", "TEXT DEFAULT ''")
    _add_column(conn, "tests", "assigned_to", "TEXT DEFAULT ''")
    if _add_column(conn, "tests", "sort_order", "INTEGER DEFAULT 0"):
        # initialise sort_order for existing tests based on created_at
        conn.execute("""
            UPDATE tests SET sort_order = (
                SELECT COUNT(*) FROM tests t2
                WHERE t2.project_id = tests.project_id AND t2.created_at <= tests.created_at AND t2.id <= tests.id
            ) - 1
        """)
    # 1.2.0: sections, expected result and version tested (empty for existing tests)
    for col in ("section", "expected_result", "version_tested"):
        _add_column(conn, "tests", col, "TEXT DEFAULT ''")
    # invite-only registration: one-time invite tokens (only a SHA-256 hash is stored).
    # Usernames are recorded as text so the history survives if a user is deleted.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS invites (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token_hash TEXT NOT NULL UNIQUE,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT DEFAULT NULL,
            used_at TEXT DEFAULT NULL,
            used_by TEXT DEFAULT NULL,
            revoked_at TEXT DEFAULT NULL,
            revoked_by TEXT DEFAULT NULL
        )
    """)
    # 1.3.0: per-project test numbers. projects.next_test_number is the next number to
    # hand out, so numbers are never reused after a test is deleted.
    _add_column(conn, "projects", "next_test_number", "INTEGER DEFAULT 1")
    if _add_column(conn, "tests", "test_number", "INTEGER"):
        # number existing tests per project in current display order (sort_order, then id)
        for proj in conn.execute("SELECT id FROM projects").fetchall():
            rows = conn.execute(
                "SELECT id FROM tests WHERE project_id = ? ORDER BY sort_order, id", (proj["id"],)
            ).fetchall()
            for n, row in enumerate(rows, 1):
                conn.execute("UPDATE tests SET test_number = ? WHERE id = ?", (n, row["id"]))
            conn.execute("UPDATE projects SET next_test_number = ? WHERE id = ?", (len(rows) + 1, proj["id"]))
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_tests_project_number ON tests(project_id, test_number)"
    )
    # 1.3.0: per-user API tokens (only a SHA-256 hash is stored)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS api_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            prefix TEXT NOT NULL,
            scope TEXT NOT NULL DEFAULT 'full',
            created_at TEXT NOT NULL,
            last_used_at TEXT DEFAULT NULL,
            revoked_at TEXT DEFAULT NULL,
            revoked_by TEXT DEFAULT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)





def allocate_test_number(conn, project_id):
    """Return the next per-project test number and advance the project's counter.

    Call inside a write transaction that also inserts the test. The UPDATE takes
    SQLite's write lock, so concurrent creators get distinct numbers, and because the
    counter only moves forward, numbers of deleted tests are never reused.
    """
    conn.execute(
        "UPDATE projects SET next_test_number = COALESCE(next_test_number, 1) + 1 WHERE id = ?",
        (project_id,),
    )
    row = conn.execute("SELECT next_test_number FROM projects WHERE id = ?", (project_id,)).fetchone()
    return row[0] - 1
