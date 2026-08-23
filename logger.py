from database import get_connection


def log_activity(user_id, action, request=None):
    ip = request.headers.get("X-Forwarded-For", request.remote_addr) if request else None
    agent = request.headers.get("User-Agent", "")[:300] if request else None
    conn = get_connection()
    try:
        exists = conn.execute("SELECT 1 FROM users WHERE id=?", (user_id,)).fetchone()
        if not exists:
            return
        conn.execute(
            "INSERT INTO activity_logs(user_id, action, ip_address, user_agent) VALUES (?, ?, ?, ?)",
            (user_id, action, ip, agent),
        )
        conn.commit()
    finally:
        conn.close()
