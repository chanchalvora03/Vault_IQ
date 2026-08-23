import base64
import json
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from database import get_connection
from encryption import decrypt_password, encrypt_password


def _key(password, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=390000)
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def export_vault(user_id, password):
    conn = get_connection()
    rows = conn.execute("SELECT website,email,password,category,favorite,notes,created_at,updated_at FROM vault WHERE user_id=?", (user_id,)).fetchall()
    conn.close()
    data = []
    for r in rows:
        data.append({"website": r["website"], "email": r["email"], "password": decrypt_password(r["password"]), "category": r["category"], "favorite": r["favorite"], "notes": r["notes"], "created_at": r["created_at"], "updated_at": r["updated_at"]})
    salt = os.urandom(16)
    token = Fernet(_key(password, salt)).encrypt(json.dumps(data).encode())
    return {"version": 1, "salt": base64.b64encode(salt).decode(), "data": token.decode()}


def import_vault(user_id, password, payload):
    salt = base64.b64decode(payload["salt"])
    data = Fernet(_key(password, salt)).decrypt(payload["data"].encode())
    records = json.loads(data.decode())
    conn = get_connection()
    for r in records:
        conn.execute("INSERT INTO vault(user_id,website,email,password,category,favorite,notes) VALUES(?,?,?,?,?,?,?)", (user_id, r["website"], r["email"], encrypt_password(r["password"]), r.get("category", "Personal"), int(r.get("favorite", 0)), r.get("notes", "")))
    conn.commit()
    conn.close()
    return len(records)
