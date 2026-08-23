import json
import os
import secrets
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, render_template, request, redirect, session, flash, jsonify, send_file
from io import BytesIO

from database import create_database, get_connection
from auth import register_user, login_user, get_user_by_id
from vault import add_credential, get_all_credentials, get_credential, update_credential, delete_credential, toggle_favorite, reveal_password
from generator import generate_password
from strength import check_strength, password_entropy
from security import analyze_vault, advisor, ml_risk_probability
from logger import log_activity
from passkey import registration_options, verify_registration, authentication_options, verify_authentication
from webauthn.helpers import bytes_to_base64url
from backup import export_vault, import_vault
from encryption import generate_key

app = Flask(__name__)
app.secret_key = os.environ.get("VAULTIQ_SECRET_KEY", "change-this-secret-key")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["AUTO_LOCK_MINUTES"] = 5

create_database()
if not os.path.exists("secret.key"):
    generate_key()


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


@app.context_processor
def inject_globals():
    from encryption import decrypt_password
    return {"csrf_token": csrf_token, "decrypt_password": decrypt_password, "ml_risk_probability": ml_risk_probability}


def csrf_required():
    token = request.form.get("csrf_token", "")

    if not token:
        token = request.headers.get("X-CSRFToken", "")

    return secrets.compare_digest(
        token,
        session.get("csrf_token", "")
    )



def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/")
        last = session.get("last_activity")
        if last:
            try:
                if datetime.fromisoformat(last) + timedelta(minutes=app.config["AUTO_LOCK_MINUTES"]) < datetime.utcnow():
                    uid = session.get("user_id")
                    session.clear()
                    flash("Vault auto-locked after inactivity.", "warning")
                    if uid:
                        log_activity(uid, "Automatic vault lock", request)
                    return redirect("/")
            except ValueError:
                pass
        session["last_activity"] = datetime.utcnow().isoformat()
        return view(*args, **kwargs)
    return wrapper


@app.route("/")
def home():
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        if not csrf_required():
            flash("Invalid security token. Refresh and try again.", "danger")
            return redirect("/register")
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")
            return redirect("/register")
        if register_user(username, password):
            # Start the new account session immediately so the user can
            # register Windows Hello as part of first-time setup.
            conn = get_connection()
            user = conn.execute("SELECT * FROM users WHERE username=?", (username.strip(),)).fetchone()
            conn.close()
            if user:
                session.clear()
                session["user_id"] = user["id"]
                session["csrf_token"] = secrets.token_urlsafe(32)
                session["last_activity"] = datetime.utcnow().isoformat()
                session["first_login_setup"] = True
                log_activity(user["id"], "Vault created", request)
                return redirect("/setup-passkey")
            flash("Registration succeeded, but setup could not be started. Please login.", "warning")
            return redirect("/")
        flash("Username already exists.", "danger")
    return render_template("register.html")


@app.route("/login", methods=["POST"])
def login():
    if not csrf_required():
        flash("Invalid security token. Refresh and try again.", "danger")
        return redirect("/")
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    user_id, error = login_user(username, password, request)
    if not user_id:
        flash(error, "danger")
        return redirect("/")
    user = get_user_by_id(user_id)
    # If a second factor is configured, never enter the vault directly.
    # The verification page decides whether Windows Hello/passkey or TOTP is used.
    if bool(user["passkey_enabled"]):
        session["pending_passkey_user"] = user_id
        session["pending_passkey_at"] = datetime.utcnow().isoformat()
        return redirect("/verify-identity")
    session.clear()
    session["user_id"] = user_id
    session["csrf_token"] = secrets.token_urlsafe(32)
    session["last_activity"] = datetime.utcnow().isoformat()
    log_activity(user_id, "Vault session started", request)
    return redirect("/dashboard")


@app.route("/verify-identity")
def verify_identity():
    user_id = session.get("pending_passkey_user")
    if not user_id:
        return redirect("/")
    user = get_user_by_id(user_id)
    if not user or not user["passkey_enabled"]:
        session.clear()
        flash("Windows Hello is not configured for this account.", "warning")
        return redirect("/")
    return render_template("verify_identity.html", user=user)


@app.route("/setup-passkey")
@login_required
def setup_passkey():
    user = get_user_by_id(session["user_id"])
    if not user:
        session.clear()
        return redirect("/")
    if user["passkey_enabled"]:
        session.pop("first_login_setup", None)
        return redirect("/dashboard")
    return render_template("setup_passkey.html", user=user, first_time=bool(session.get("first_login_setup")))


@app.route("/setup-passkey/skip", methods=["POST"])
@login_required
def skip_passkey_setup():
    if not csrf_required():
        flash("Invalid security token. Refresh and try again.", "danger")
        return redirect("/setup-passkey")
    session.pop("first_login_setup", None)
    flash("Windows Hello setup skipped. You can enable it later from Security Center.", "info")
    return redirect("/dashboard")


@app.route("/passkey/status", methods=["GET"])
@login_required
def passkey_status():
    user = get_user_by_id(session["user_id"])
    return jsonify({"enabled": bool(user and user["passkey_enabled"])})


@app.route("/passkey/register/options", methods=["POST"])
@login_required
def passkey_register_options():
    if not csrf_required(): return jsonify({"ok": False}), 400
    user = get_user_by_id(session["user_id"])
    options = registration_options(user["username"], user["id"], user["passkey_id"])
    session["passkey_registration_challenge"] = bytes_to_base64url(options.challenge)
    session["passkey_registration_at"] = datetime.utcnow().isoformat()
    return jsonify(json.loads(__import__("webauthn").options_to_json(options)))


@app.route("/passkey/register/verify", methods=["POST"])
@login_required
def passkey_register_verify():
    if not csrf_required(): return jsonify({"ok": False}), 400
    challenge = session.pop("passkey_registration_challenge", None)
    created_at = session.pop("passkey_registration_at", None)
    if not challenge: return jsonify({"ok": False, "error": "Registration expired"}), 400
    try:
        if created_at and datetime.fromisoformat(created_at) + timedelta(minutes=5) < datetime.utcnow():
            return jsonify({"ok": False, "error": "Registration request expired. Please try again."}), 400
        verification = verify_registration(request.get_json(), challenge)
        conn = get_connection()
        conn.execute("UPDATE users SET passkey_enabled=1, passkey_id=?, passkey_public_key=?, passkey_sign_count=? WHERE id=?", (base64url_encode(verification.credential_id), bytes_to_base64url(verification.credential_public_key), verification.sign_count, session["user_id"]))
        conn.commit(); conn.close()
        session.pop("first_login_setup", None)
        log_activity(session["user_id"], "Registered platform passkey", request)
        return jsonify({"ok": True, "redirect": "/dashboard"})
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


def base64url_encode(value):
    import base64
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


@app.route("/passkey/auth/options", methods=["POST"])
def passkey_auth_options():
    if not secrets.compare_digest(request.headers.get("X-CSRFToken", ""), session.get("csrf_token", "")):
        return jsonify({"ok": False, "error": "Invalid security token"}), 400
    user_id = session.get("pending_passkey_user")
    if not user_id: return jsonify({"ok": False}), 401
    user = get_user_by_id(user_id)
    if not user or not user["passkey_enabled"]: return jsonify({"ok": False, "error": "Passkey not enabled"}), 400
    options = authentication_options(user["passkey_id"])
    session["passkey_auth_challenge"] = bytes_to_base64url(options.challenge)
    session["passkey_auth_at"] = datetime.utcnow().isoformat()
    return jsonify(json.loads(__import__("webauthn").options_to_json(options)))


@app.route("/passkey/auth/verify", methods=["POST"])
def passkey_auth_verify():
    if not secrets.compare_digest(request.headers.get("X-CSRFToken", ""), session.get("csrf_token", "")):
        return jsonify({"ok": False, "error": "Invalid security token"}), 400
    user_id = session.get("pending_passkey_user")
    challenge = session.pop("passkey_auth_challenge", None)
    created_at = session.pop("passkey_auth_at", None)
    if not user_id or not challenge: return jsonify({"ok": False}), 401
    user = get_user_by_id(user_id)
    try:
        if created_at and datetime.fromisoformat(created_at) + timedelta(minutes=5) < datetime.utcnow():
            return jsonify({"ok": False, "error": "Authentication request expired. Please try again."}), 400
        verification = verify_authentication(request.get_json(), challenge, user["passkey_public_key"], user["passkey_sign_count"] or 0)
        conn = get_connection(); conn.execute("UPDATE users SET passkey_sign_count=? WHERE id=?", (verification.new_sign_count, user_id)); conn.commit(); conn.close()
        session.clear(); session["user_id"] = user_id; session["csrf_token"] = secrets.token_urlsafe(32); session["last_activity"] = datetime.utcnow().isoformat()
        log_activity(user_id, "Passkey authentication successful", request)
        return jsonify({"ok": True, "redirect": "/dashboard"})
    except Exception as exc:
        log_activity(user_id, "Failed passkey authentication", request)
        return jsonify({"ok": False, "error": str(exc)}), 403


@app.route("/dashboard")
@login_required
def dashboard():
    analysis = analyze_vault(session["user_id"])
    conn = get_connection()
    logs = conn.execute("SELECT * FROM activity_logs WHERE user_id=? ORDER BY id DESC LIMIT 8", (session["user_id"],)).fetchall()
    conn.close()
    return render_template("dashboard.html", stats=analysis, advice=advisor(analysis), logs=logs)


@app.route("/vault")
@login_required
def vault():
    keyword = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()
    favorites = request.args.get("favorites") == "1"
    credentials = get_all_credentials(session["user_id"], keyword, category, favorites)
    return render_template("vault.html", credentials=credentials, keyword=keyword, category=category, favorites=favorites)


@app.route("/add", methods=["GET", "POST"])
@login_required
def add():
    if request.method == "POST":
        if not csrf_required():
            flash("Invalid security token.", "danger")
            return redirect("/add")
        add_credential(session["user_id"], request.form["website"], request.form["email"], request.form["password"], request.form.get("notes", ""), request.form.get("category", "Personal"), request.form.get("favorite") == "on", request)
        flash("Credential added successfully.", "success")
        return redirect("/vault")
    return render_template("add_password.html", credential=None)


@app.route("/edit/<int:credential_id>", methods=["GET", "POST"])
@login_required
def edit(credential_id):
    row = get_credential(session["user_id"], credential_id)
    if not row:
        flash("Credential not found.", "danger")
        return redirect("/vault")
    if request.method == "POST":
        if not csrf_required():
            flash("Invalid security token.", "danger")
            return redirect(f"/edit/{credential_id}")
        update_credential(session["user_id"], credential_id, request.form["website"], request.form["email"], request.form["password"], request.form.get("notes", ""), request.form.get("category", "Personal"), request.form.get("favorite") == "on", request)
        flash("Credential updated.", "success")
        return redirect("/vault")
    return render_template("add_password.html", credential=row, edit_mode=True)


@app.route("/delete/<int:credential_id>", methods=["POST"])
@login_required
def delete_route(credential_id):
    if not csrf_required():
        flash("Invalid security token.", "danger")
        return redirect("/vault")
    if delete_credential(session["user_id"], credential_id, request):
        flash("Credential deleted.", "success")
    return redirect("/vault")


@app.route("/favorite/<int:credential_id>", methods=["POST"])
@login_required
def favorite(credential_id):
    if csrf_required():
        toggle_favorite(session["user_id"], credential_id, request)
    return redirect(request.referrer or "/vault")


@app.route("/reveal/<int:credential_id>", methods=["POST"])
@login_required
def reveal(credential_id):
    if not csrf_required():
        return jsonify({"ok": False, "error": "Invalid token"}), 400
    user = get_user_by_id(session["user_id"])
    if not request.form.get("master_password") or not __import__("bcrypt").checkpw(request.form["master_password"].encode(), user["password_hash"].encode()):
        return jsonify({"ok": False, "error": "Re-authentication failed"}), 403
    value = reveal_password(session["user_id"], credential_id, request)
    return jsonify({"ok": value is not None, "password": value})


@app.route("/generator", methods=["GET", "POST"])
@login_required
def generator():
    generated = None
    entropy = None
    if request.method == "POST":
        generated = generate_password(request.form.get("length", 20), request.form.get("upper") == "on", request.form.get("lower") == "on", request.form.get("digits") == "on", request.form.get("symbols") == "on")
        entropy = password_entropy(generated)
    return render_template("generator.html", generated=generated, entropy=entropy)


@app.route("/security")
@login_required
def security_page():
    analysis = analyze_vault(session["user_id"])
    user = get_user_by_id(session["user_id"])
    return render_template("security.html", stats=analysis, user=user, advice=advisor(analysis))


@app.route("/breach-check/<int:credential_id>", methods=["POST"])
@login_required
def breach_check(credential_id):
    from breach import check_password_breach
    if not csrf_required(): return jsonify({"ok": False}), 400
    user = get_user_by_id(session["user_id"])
    if not __import__("bcrypt").checkpw(request.form.get("master_password", "").encode(), user["password_hash"].encode()):
        return jsonify({"ok": False, "error": "Re-authentication failed"}), 403
    row = get_credential(session["user_id"], credential_id)
    if not row: return jsonify({"ok": False, "error": "Not found"}), 404
    try:
        count = check_password_breach(__import__("encryption").decrypt_password(row["password"]))
        log_activity(session["user_id"], f"Breach check for credential {credential_id}", request)
        return jsonify({"ok": True, "count": count})
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 502


@app.route("/backup/export", methods=["POST"])
@login_required
def backup_export():
    if not csrf_required(): return redirect("/security")
    password = request.form.get("backup_password", "")
    if len(password) < 8:
        flash("Backup password must be at least 8 characters.", "danger")
        return redirect("/security")
    payload = export_vault(session["user_id"], password)
    data = json.dumps(payload).encode()
    log_activity(session["user_id"], "Encrypted vault backup exported", request)
    return send_file(BytesIO(data), mimetype="application/json", as_attachment=True, download_name="vaultiq_backup.vaultiq")


@app.route("/backup/import", methods=["POST"])
@login_required
def backup_import():
    if not csrf_required(): return redirect("/security")
    file = request.files.get("backup_file")
    password = request.form.get("backup_password", "")
    if not file:
        flash("Select a .vaultiq backup file.", "danger")
        return redirect("/security")
    try:
        payload = json.load(file)
        count = import_vault(session["user_id"], password, payload)
        log_activity(session["user_id"], f"Imported {count} encrypted backup credentials", request)
        flash(f"Restored {count} credentials.", "success")
    except Exception:
        flash("Could not decrypt/restore the backup. Check the backup password.", "danger")
    return redirect("/security")


@app.route("/logout")
def logout():
    uid = session.get("user_id")
    session.clear()
    if uid: log_activity(uid, "Logged out", request)
    flash("Logged out successfully.", "info")
    return redirect("/")


if __name__ == "__main__":
    app.run(debug=True)
