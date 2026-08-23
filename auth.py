from datetime import datetime, timedelta
import sqlite3
import bcrypt
from database import get_connection
from logger import log_activity

LOCK_MINUTES = 5
MAX_FAILURES = 5


def register_user(username, password):
    if not username or len(password) < 8:
        return False
    conn = get_connection()
    try:
        conn.execute("INSERT INTO users(username, password_hash) VALUES (?, ?)", (username.strip(), bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()))
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()


def get_user_by_id(user_id):
    conn = get_connection()
    row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    return row


def login_user(username, password, request=None):
    conn = get_connection()
    row = conn.execute("SELECT * FROM users WHERE username=?", (username.strip(),)).fetchone()
    if not row:
        conn.close()
        return None, "Invalid username or password"

    if row["locked_until"]:
        try:
            if datetime.fromisoformat(str(row["locked_until"])) > datetime.utcnow():
                conn.close()
                return None, "Account temporarily locked. Try again later."
        except ValueError:
            pass

    ok = bcrypt.checkpw(password.encode(), row["password_hash"].encode())
    if not ok:
        failures = row["failed_logins"] + 1
        if failures >= MAX_FAILURES:
            locked_until = datetime.utcnow() + timedelta(minutes=LOCK_MINUTES)
            conn.execute("UPDATE users SET failed_logins=0, locked_until=? WHERE id=?", (locked_until.isoformat(), row["id"]))
            message = f"Too many failed attempts. Locked for {LOCK_MINUTES} minutes."
        else:
            conn.execute("UPDATE users SET failed_logins=? WHERE id=?", (failures, row["id"]))
            message = "Invalid username or password"
        conn.commit()
        conn.close()
        log_activity(row["id"], "Failed login attempt", request)
        return None, message

    conn.execute("UPDATE users SET failed_logins=0, locked_until=NULL, last_login=CURRENT_TIMESTAMP WHERE id=?", (row["id"],))
    conn.commit()
    conn.close()
    log_activity(row["id"], "Successful password login", request)
    return row["id"], None
