import sqlite3

DB_NAME = "vault.db"


def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _add_column_if_missing(conn, table, column, definition):
    cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def create_database():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            twofa_enabled INTEGER DEFAULT 0,
            twofa_secret TEXT,
            failed_logins INTEGER DEFAULT 0,
            locked_until TIMESTAMP,
            last_login TIMESTAMP,
            passkey_enabled INTEGER DEFAULT 0,
            passkey_id TEXT,
            passkey_public_key TEXT,
            passkey_sign_count INTEGER DEFAULT 0
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS vault (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            website TEXT NOT NULL,
            email TEXT NOT NULL,
            password TEXT NOT NULL,
            category TEXT DEFAULT 'Personal',
            favorite INTEGER DEFAULT 0,
            notes TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            ip_address TEXT,
            user_agent TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    # Migration for databases created by VaultIQ v1.
    _add_column_if_missing(conn, "users", "twofa_enabled", "INTEGER DEFAULT 0")
    _add_column_if_missing(conn, "users", "twofa_secret", "TEXT")
    _add_column_if_missing(conn, "users", "failed_logins", "INTEGER DEFAULT 0")
    _add_column_if_missing(conn, "users", "locked_until", "TIMESTAMP")
    _add_column_if_missing(conn, "users", "last_login", "TIMESTAMP")
    _add_column_if_missing(conn, "users", "passkey_enabled", "INTEGER DEFAULT 0")
    _add_column_if_missing(conn, "users", "passkey_id", "TEXT")
    _add_column_if_missing(conn, "users", "passkey_public_key", "TEXT")
    _add_column_if_missing(conn, "users", "passkey_sign_count", "INTEGER DEFAULT 0")
    _add_column_if_missing(conn, "activity_logs", "ip_address", "TEXT")
    _add_column_if_missing(conn, "activity_logs", "user_agent", "TEXT")

    conn.commit()
    conn.close()
