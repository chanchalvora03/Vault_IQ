from database import get_connection
from encryption import encrypt_password, decrypt_password
from logger import log_activity


def add_credential(user_id, website, email, password, notes, category="Personal", favorite=0, request=None):
    conn = get_connection()
    conn.execute(
        "INSERT INTO vault(user_id, website, email, password, category, favorite, notes) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (user_id, website.strip(), email.strip(), encrypt_password(password), category, int(bool(favorite)), notes.strip()),
    )
    conn.commit()
    conn.close()
    log_activity(user_id, f"Added credential for {website}", request)


def get_all_credentials(user_id, keyword="", category="", favorites_only=False):
    conn = get_connection()
    sql = "SELECT id, website, email, password, category, favorite, notes, created_at, updated_at FROM vault WHERE user_id=?"
    params = [user_id]
    if keyword:
        sql += " AND (website LIKE ? OR email LIKE ? OR notes LIKE ?)"
        params += [f"%{keyword}%"] * 3
    if category:
        sql += " AND category=?"
        params.append(category)
    if favorites_only:
        sql += " AND favorite=1"
    sql += " ORDER BY favorite DESC, id DESC"
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return rows


def get_credential(user_id, credential_id):
    conn = get_connection()
    row = conn.execute("SELECT * FROM vault WHERE id=? AND user_id=?", (credential_id, user_id)).fetchone()
    conn.close()
    return row


def update_credential(user_id, credential_id, website, email, password, notes, category, favorite, request=None):
    conn = get_connection()
    conn.execute("""
        UPDATE vault SET website=?, email=?, password=?, notes=?, category=?, favorite=?, updated_at=CURRENT_TIMESTAMP
        WHERE id=? AND user_id=?
    """, (website.strip(), email.strip(), encrypt_password(password), notes.strip(), category, int(bool(favorite)), credential_id, user_id))
    conn.commit()
    changed = conn.total_changes
    conn.close()
    if changed:
        log_activity(user_id, f"Updated credential {credential_id}", request)
    return bool(changed)


def delete_credential(user_id, credential_id, request=None):
    conn = get_connection()
    conn.execute("DELETE FROM vault WHERE id=? AND user_id=?", (credential_id, user_id))
    changed = conn.total_changes
    conn.commit()
    conn.close()
    if changed:
        log_activity(user_id, f"Deleted credential {credential_id}", request)
    return bool(changed)


def toggle_favorite(user_id, credential_id, request=None):
    conn = get_connection()
    conn.execute("UPDATE vault SET favorite=CASE favorite WHEN 1 THEN 0 ELSE 1 END WHERE id=? AND user_id=?", (credential_id, user_id))
    changed = conn.total_changes
    conn.commit()
    conn.close()
    if changed:
        log_activity(user_id, f"Toggled favorite {credential_id}", request)
    return bool(changed)


def reveal_password(user_id, credential_id, request=None):
    row = get_credential(user_id, credential_id)
    if not row:
        return None
    log_activity(user_id, f"Revealed credential {credential_id}", request)
    return decrypt_password(row["password"])
