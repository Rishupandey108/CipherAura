"""CipherAura Flask application. Start with python app.py."""
import functools
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from flask import Flask, current_app, g, jsonify, redirect, request, send_from_directory

import pymysql
from flask import Flask, current_app, g, jsonify, request, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge
from config import BASE_DIR, settings
from database import initialize, get_db, execute, one, rows, scalar
from security import (b64, unb64, sha, digest, seal, open_sealed, file_aad, master_aad,
                      challenge_value, rsa_key, ec_key, wrap, verify_signature,
                      register_webauthn, verify_webauthn, master_key)
from storage import ObjectStore
import password_reset as recovery

COOKIE = "securevault_sid"
USER_FIELDS = "id,username,email,full_name,phone,organization,department,city,state,country,role,created_at,CASE WHEN rsa_public IS NULL THEN FALSE ELSE TRUE END AS key_ready"
FILE_FIELDS = "f.id,f.owner_id,f.filename,f.media_type,f.size_bytes,f.version_no,f.cipher_hash,f.created_at,f.updated_at,u.full_name AS owner_name,u.username AS owner_username"

class ApiError(Exception):
    def __init__(self, message, status=400, commit=False):
        super().__init__(message)
        self.status, self.commit = status, commit

def now():
    return int(time.time() * 1000)

def new_id():
    return str(uuid.uuid4())

def text_field(body, name, minimum, maximum):
    value = body.get(name)
    if not isinstance(value, str) or not minimum <= len(value.strip()) <= maximum or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ApiError(f"Invalid {name.replace('_', ' ')} ({minimum}–{maximum} characters required).")
    return value.strip()

def body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError("Expected a JSON request body.")
    return data

def required(row, message="Record unavailable."):
    if row is None:
        raise ApiError(message, 404)
    return row

def password_valid(value):
    return isinstance(value, str) and 12 <= len(value) <= 128

def audit(actor, fid, event, outcome, detail):
    execute("INSERT INTO audit_log(id,actor_id,file_id,event_type,outcome,detail,created_at) VALUES(?,?,?,?,?,?,?)",
            (new_id(), actor, fid, event, outcome, str(detail)[:500], now()))

def user(uid):
    data = required(one("SELECT " + USER_FIELDS + " FROM users WHERE id=?", (uid,)), "Account unavailable.")
    data["key_ready"] = bool(data["key_ready"])
    return data

def uid():
    session = getattr(g, "web_session", None)
    if not session or not session["user_id"]:
        raise ApiError("Please sign in.", 401)
    return session["user_id"]

def admin():
    if user(uid())["role"] != "ADMIN":
        raise ApiError("Administrator access required.", 403)

def new_session(user_id=None):
    token = b64(secrets.token_bytes(32))
    sid_hash = digest(token.encode())
    csrf = b64(secrets.token_bytes(32))
    expires = now() + current_app.config["SESSION_SECONDS"] * 1000
    execute("INSERT INTO web_sessions(sid_hash,user_id,csrf,expires_at,enrollment) VALUES(?,?,?,?,NULL)",
            (sid_hash, user_id, csrf, expires))
    g.web_session = {"sid_hash": sid_hash, "user_id": user_id, "csrf": csrf, "expires_at": expires, "enrollment": None}
    g.cookie_token = token
    return g.web_session

def session_data():
    session = g.web_session or new_session()
    return {"csrf": session["csrf"], "user": user(session["user_id"]) if session["user_id"] else None,
            "demo": current_app.config["DEMO_AUTH"], "reset_delivery": recovery.delivery_mode(current_app.config), "origin": current_app.config["APP_ORIGIN"], "rpId": current_app.config["APP_RP_ID"]}

def lock_file(fid):
    return required(one("SELECT * FROM files WHERE id=? FOR UPDATE", (fid,)), "File unavailable.")

def grant(fid, recipient):
    return one("SELECT * FROM file_grants WHERE file_id=? AND recipient_id=?", (fid, recipient))

def owner(file, actor):
    if file["owner_id"] != actor:
        raise ApiError("Only the file owner can manage permissions.", 403)

def recipient_key(recipient):
    data = required(one("SELECT rsa_public,role FROM users WHERE id=?", (recipient,)), "Recipient unavailable.")
    if data["role"] != "USER" or not data["rsa_public"]:
        raise ApiError("Every recipient must have an enrolled public encryption key.")
    return data["rsa_public"]

def get_recipients(fid):
    return {r["recipient_id"] for r in rows("SELECT recipient_id FROM file_grants WHERE file_id=?", (fid,))}

def uploaded_file():
    file = request.files.get("file")
    if file is None:
        raise ApiError("Choose a file.")
    name = file.filename or ""
    if not name or len(name) > 200 or "/" in name or "\\" in name or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ApiError("Invalid file name.")
    data = file.read(current_app.config["MAX_FILE_SIZE"] + 1)
    if not data or len(data) > current_app.config["MAX_FILE_SIZE"]:
        raise ApiError("Choose a non-empty file up to 10 MB.")
    return name, (file.mimetype or "application/octet-stream")[:120], data

def object_store():
    return current_app.extensions["object_store"]

def server_master():
    return current_app.extensions["master_key"]

def encrypt_version(fid, version, plaintext, recipients):
    dek = secrets.token_bytes(32)
    iv, ciphertext = seal(dek, plaintext, file_aad(fid, version))
    miv, mw = seal(server_master(), dek, master_aad(fid, version))
    envelopes = {recipient: wrap(recipient_key(recipient), dek) for recipient in recipients}
    key = f"{fid}/v{version}-{new_id()}.enc"
    object_store().put(key, ciphertext)
    g.new_objects.append(key)
    return dict(key=key, cipher_hash=digest(ciphertext), iv=b64(iv), master_iv=b64(miv), master_wrap=b64(mw), envelopes=envelopes)

def current_cipher(file):
    ciphertext = object_store().get(file["object_key"])
    if not hmac.compare_digest(digest(ciphertext), file["cipher_hash"]):
        raise ValueError("Stored ciphertext integrity check failed")
    return ciphertext

def unwrap_master(file):
    return open_sealed(server_master(), unb64(file["master_iv"]), unb64(file["master_wrap"]), master_aad(file["id"], file["version_no"]))

def current_plain(file):
    return open_sealed(unwrap_master(file), unb64(file["iv"]), current_cipher(file), file_aad(file["id"], file["version_no"]))

def save_grants(fid, version, encrypted):
    execute("DELETE FROM file_grants WHERE file_id=?", (fid,))
    for recipient, envelope in encrypted["envelopes"].items():
        execute("INSERT INTO file_grants(file_id,recipient_id,envelope,version_no) VALUES(?,?,?,?)", (fid, recipient, envelope, version))

def replace_version(file, filename, media_type, plaintext, recipients):
    fid, version = file["id"], file["version_no"] + 1
    result = encrypt_version(fid, version, plaintext, recipients)
    execute("UPDATE files SET filename=?,media_type=?,size_bytes=?,version_no=?,object_key=?,cipher_hash=?,iv=?,master_iv=?,master_wrap=?,updated_at=? WHERE id=?",
            (filename, media_type, len(plaintext), version, result["key"], result["cipher_hash"], result["iv"], result["master_iv"], result["master_wrap"], now(), fid))
    save_grants(fid, version, result)
    execute("UPDATE challenges SET used=TRUE WHERE file_id=? AND used=FALSE", (fid,))
    g.old_objects.append(file["object_key"])
    return version

def create_app(overrides=None):
    app = Flask(__name__, static_folder=str(BASE_DIR / "static"), static_url_path="")
    app.config.update(settings())
    if overrides:
        app.config.update(overrides)
    app.extensions["master_key"] = master_key(app.config)
    initialize(app)
    app.extensions["object_store"] = ObjectStore(app.config)
    attempts, attempts_lock = {}, threading.Lock()
    reset_attempts, reset_attempts_lock = {}, threading.Lock()

    with app.app_context():
        try:
            account = one("SELECT id,email FROM users WHERE role='ADMIN'")
            admin_email = app.config.get("ADMIN_EMAIL", "")
            if admin_email and not recovery.valid_email(admin_email):
                raise RuntimeError("ADMIN_EMAIL must be a valid email address.")
            if not account:
                password = app.config["ADMIN_PASSWORD"]
                if not password_valid(password):
                    raise RuntimeError("Set ADMIN_PASSWORD to a strong password of at least 12 characters.")
                execute("INSERT INTO users(id,username,email,password_hash,full_name,phone,organization,department,city,state,country,role,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (new_id(), "admin", admin_email or "admin@CipherAura.local", generate_password_hash(password, method="scrypt"),
                         "System Administrator", "0000000000", "CipherAura", "Security", "Local", "Local", "Local", "ADMIN", now()))
            elif admin_email and account["email"] != admin_email:
                execute("UPDATE users SET email=? WHERE id=?", (admin_email, account["id"]))
                execute("UPDATE password_resets SET used=TRUE WHERE user_id=?", (account["id"],))
                audit(account["id"], None, "ADMIN_EMAIL_UPDATE", "SUCCESS", "Administrator recovery address updated from server configuration")
            get_db().commit()
        finally:
            get_db().close()
            g.pop("db", None)

    @app.before_request
    def begin_request():
        if not request.path.startswith("/api/"):
            return
        g.new_objects, g.old_objects, g.commit_error = [], [], False
        get_db()
        g.web_session = None
        raw = request.cookies.get(COOKIE, "")
        if 20 <= len(raw) <= 120:
            row = one("SELECT * FROM web_sessions WHERE sid_hash=? FOR UPDATE", (digest(raw.encode()),))
            if row and row["expires_at"] > now():
                g.web_session = row
                expiry = now() + app.config["SESSION_SECONDS"] * 1000
                execute("UPDATE web_sessions SET expires_at=? WHERE sid_hash=?", (expiry, row["sid_hash"]))
            elif row:
                execute("DELETE FROM web_sessions WHERE sid_hash=?", (row["sid_hash"],))
                g.clear_cookie = True
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            session = g.web_session
            token = request.headers.get("X-CSRF-Token", "")
            if not session or not hmac.compare_digest(session["csrf"], token):
                raise ApiError("Session verification failed. Refresh the page and retry.", 403)
            
            # ---------------------------------------------------------------------------------------------------Just adding new function 
    @app.before_request
    def use_localhost():
        if request.host.split(":")[0] == "127.0.0.1":
            return redirect(request.url.replace("127.0.0.1", "localhost", 1), code=307)

        
    @app.after_request
    def finish_request(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), publickey-credentials-get=(self), publickey-credentials-create=(self)"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        if "db" in g:
            try:
                commit = response.status_code < 400 or getattr(g, "commit_error", False)
                if commit:
                    get_db().commit()
                    for key in getattr(g, "old_objects", []):
                        try:
                            object_store().delete(key)
                        except Exception:
                            app.logger.warning("Old ciphertext cleanup failed")
                else:
                    get_db().rollback()
                    for key in getattr(g, "new_objects", []):
                        try:
                            object_store().delete(key)
                        except Exception:
                            app.logger.warning("Object rollback cleanup failed")
            except Exception:
                get_db().rollback()
                app.logger.exception("Database transaction failed")
                response = jsonify(message="Database transaction failed.")
                response.status_code = 500
        if getattr(g, "cookie_token", None) and response.status_code < 400:
            response.set_cookie(COOKIE, g.cookie_token, httponly=True, secure=app.config["COOKIE_SECURE"], samesite="Strict", path="/")
        elif getattr(g, "clear_cookie", False):
            response.delete_cookie(COOKIE, path="/", samesite="Strict", secure=app.config["COOKIE_SECURE"], httponly=True)
        return response

    @app.teardown_appcontext
    def close_db(error):
        db = g.pop("db", None)
        if db:
            db.close()

    @app.errorhandler(ApiError)
    def api_error(error):
        g.commit_error = error.commit
        return jsonify(message=str(error)), error.status

    @app.errorhandler(pymysql.err.IntegrityError)
    @app.errorhandler(sqlite3.IntegrityError)
    def duplicate(error):
        return jsonify(message="Username, email or record already exists."), 409

    @app.errorhandler(RequestEntityTooLarge)
    def too_large(error):
        return jsonify(message="File must be no more than 10 MB."), 413

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(message=error.description), error.code

    @app.errorhandler(Exception)
    def general_error(error):
        app.logger.exception("Application request failed")
        return jsonify(message="Operation failed. Check server logs or contact the administrator."), 500

    @app.get("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    @app.get("/api/session")
    def session():
        # Bound cleanup for expired server-side sessions.
        execute("DELETE FROM web_sessions WHERE expires_at<?", (now(),))
        return jsonify(session_data())

    @app.post("/api/register")
    def register():
        m = body()
        username = text_field(m, "username", 4, 40).lower()
        email = text_field(m, "email", 5, 120).lower()
        password = m.get("password")
        if not re.fullmatch(r"[a-z0-9_.-]+", username) or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            raise ApiError("Enter a valid username and email.")
        if not password_valid(password) or password != m.get("confirm_password"):
            raise ApiError("Use matching passwords of 12–128 characters.")
        phone = text_field(m, "phone", 7, 24)
        if not re.fullmatch(r"[+0-9 ()-]+", phone):
            raise ApiError("Enter a valid phone number.")
        actor = new_id()
        execute("INSERT INTO users(id,username,email,password_hash,full_name,phone,organization,department,city,state,country,role,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (actor, username, email, generate_password_hash(password, method="scrypt"), text_field(m, "full_name", 2, 100), phone,
                 text_field(m, "organization", 2, 100), text_field(m, "department", 2, 100), text_field(m, "city", 2, 80),
                 text_field(m, "state", 2, 80), text_field(m, "country", 2, 80), "USER", now()))
        audit(actor, None, "REGISTER", "SUCCESS", "Account created")
        return jsonify(message="Account created. Sign in to activate your secure device.")

    @app.post("/api/login")
    def login():
        m = body()
        username = text_field(m, "username", 1, 120).lower()
        password = m.get("password", "")
        ip = request.remote_addr or "local"
        moment = now()
        with attempts_lock:
            for key in list(attempts):
                if moment - attempts[key][0] > 300000:
                    del attempts[key]
            count = attempts.get(ip, (moment, 0))
            attempts[ip] = (count[0], count[1] + 1)
            if count[1] >= 15:
                raise ApiError("Too many login attempts. Try again in five minutes.", 429)
        row = one("SELECT id,password_hash FROM users WHERE username=? OR email=? FOR UPDATE", (username, username))
        if not row or not isinstance(password, str) or len(password) > 128 or not check_password_hash(row["password_hash"], password):
            audit(row["id"] if row else None, None, "LOGIN", "DENIED", "Invalid credentials")
            raise ApiError("Invalid username or password.", 401, commit=True)
        with attempts_lock:
            attempts.pop(ip, None)
        execute("DELETE FROM web_sessions WHERE sid_hash=?", (g.web_session["sid_hash"],))
        new_session(row["id"])
        audit(row["id"], None, "LOGIN", "SUCCESS", "Server-side session established")
        return jsonify(session_data())

    @app.post("/api/logout")
    def logout():
        actor = uid()
        audit(actor, None, "LOGOUT", "SUCCESS", "Session ended")
        execute("DELETE FROM web_sessions WHERE sid_hash=?", (g.web_session["sid_hash"],))
        g.clear_cookie = True
        return jsonify(message="Signed out.")

    def rate_limit_reset(kind, maximum):
        ip = request.remote_addr or "local"
        moment = now()
        with reset_attempts_lock:
            for key in list(reset_attempts):
                if moment - reset_attempts[key][0] >= 900000:
                    del reset_attempts[key]
            key = (kind, ip)
            start, count = reset_attempts.get(key, (moment, 0))
            if count >= maximum:
                raise ApiError("Too many recovery attempts. Try again in 15 minutes.", 429)
            reset_attempts[key] = (start, count + 1)

    @app.post("/api/password/forgot")
    def forgot_password():
        if recovery.delivery_mode(app.config) == "disabled":
            raise ApiError("Password recovery delivery is not configured. Contact the administrator.", 503)
        rate_limit_reset("request", 10)
        email = body().get("email", "")
        if not isinstance(email, str) or not recovery.valid_email(email.strip().lower()):
            raise ApiError("Enter a valid registered email address.")
        moment = now()
        email = email.strip().lower()
        # Lock account before its reset rows. Generic response for missing/rate-limited accounts.
        account = one("SELECT id,email FROM users WHERE email=? FOR UPDATE", (email,))
        if not account:
            return jsonify(message=recovery.RESET_MESSAGE)
        actor = account["id"]
        recent = rows("SELECT created_at FROM password_resets WHERE user_id=? AND created_at>? ORDER BY created_at DESC", (actor, moment-900000))
        if len(recent) >= 3 or recent and moment-recent[0]["created_at"] < 60000:
            return jsonify(message=recovery.RESET_MESSAGE)
        execute("DELETE FROM password_resets WHERE expires_at<?", (moment-86400000,))
        # Invalidate old links; keep audit/rate history. Store only SHA-256 digest of the 256-bit token.
        execute("UPDATE password_resets SET used=TRUE WHERE user_id=? AND used=FALSE", (actor,))
        token = secrets.token_urlsafe(32)
        token_hash = digest(token.encode())
        execute("INSERT INTO password_resets(token_hash,user_id,created_at,expires_at,used) VALUES(?,?,?,?,FALSE)",
                (token_hash, actor, moment, moment+900000))
        try:
            recovery.deliver(app.config, account["email"], token)
            audit(actor, None, "PASSWORD_RESET_REQUEST", "SUCCESS", "Recovery link delivered to configured channel")
        except Exception:
            execute("UPDATE password_resets SET used=TRUE WHERE token_hash=?", (token_hash,))
            # Do not log email, raw token, SMTP credentials or provider exception body.
            app.logger.warning("Password recovery delivery failed. Verify recovery channel configuration.")
            audit(actor, None, "PASSWORD_RESET_REQUEST", "DENIED", "Recovery delivery failed")
        return jsonify(message=recovery.RESET_MESSAGE)

    @app.post("/api/password/reset")
    def reset_password():
        rate_limit_reset("confirm", 15)
        m = body()
        token, next_password = m.get("token"), m.get("password")
        invalid = "Reset link is invalid, expired or already used. Request a new link."
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            raise ApiError(invalid)
        if not password_valid(next_password) or next_password != m.get("confirm_password"):
            raise ApiError("Use matching passwords of 12–128 characters.")
        token_hash = digest(token.encode())
        candidate = one("SELECT user_id FROM password_resets WHERE token_hash=?", (token_hash,))
        if not candidate:
            raise ApiError(invalid)
        actor = candidate["user_id"]
        account = one("SELECT id FROM users WHERE id=? FOR UPDATE", (actor,))
        reset = one("SELECT * FROM password_resets WHERE token_hash=? FOR UPDATE", (token_hash,))
        if not account or not reset or reset["used"] or reset["expires_at"] <= now():
            raise ApiError(invalid)
        execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(next_password, method="scrypt"), actor))
        execute("UPDATE password_resets SET used=TRUE WHERE user_id=?", (actor,))
        execute("DELETE FROM web_sessions WHERE user_id=? OR sid_hash=?", (actor, g.web_session["sid_hash"]))
        execute("UPDATE challenges SET used=TRUE WHERE user_id=? AND used=FALSE", (actor,))
        new_session()  # new anonymous session, even if link was opened while signed in
        audit(actor, None, "PASSWORD_RESET", "SUCCESS", "Password reset; sessions and pending challenges revoked")
        return jsonify(message="Password reset successfully. Sign in with your new password.", csrf=g.web_session["csrf"], user=None)

    @app.put("/api/profile")
    def profile():
        actor = uid()
        m = body()
        phone = text_field(m, "phone", 7, 24)
        if not re.fullmatch(r"[+0-9 ()-]+", phone):
            raise ApiError("Enter a valid phone number.")
        execute("UPDATE users SET full_name=?,phone=?,organization=?,department=?,city=?,state=?,country=? WHERE id=?",
                (text_field(m, "full_name", 2, 100), phone, text_field(m, "organization", 2, 100), text_field(m, "department", 2, 100),
                 text_field(m, "city", 2, 80), text_field(m, "state", 2, 80), text_field(m, "country", 2, 80), actor))
        audit(actor, None, "PROFILE_UPDATE", "SUCCESS", "Profile updated")
        return jsonify(user(actor))

    @app.put("/api/password")
    def password():
        actor, m = uid(), body()
        next_password = m.get("password")
        if not password_valid(next_password) or next_password != m.get("confirm_password"):
            raise ApiError("Use matching passwords of 12–128 characters.")
        old = m.get("current_password")
        account = one("SELECT password_hash FROM users WHERE id=? FOR UPDATE", (actor,))
        if not isinstance(old, str) or len(old) > 128 or not check_password_hash(account["password_hash"], old):
            raise ApiError("Current password is incorrect.", 403)
        execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(next_password, method="scrypt"), actor))
        execute("DELETE FROM web_sessions WHERE user_id=? AND sid_hash<>?", (actor, g.web_session["sid_hash"]))
        execute("UPDATE password_resets SET used=TRUE WHERE user_id=?", (actor,))
        execute("UPDATE challenges SET used=TRUE WHERE user_id=? AND used=FALSE", (actor,))
        audit(actor, None, "PASSWORD_CHANGE", "SUCCESS", "Password changed; other sessions and outstanding reset links revoked")
        return jsonify(message="Password updated.")

    @app.get("/api/recipients")
    def recipients():
        return jsonify(rows("SELECT id,username,full_name,department,organization FROM users WHERE id<>? AND role='USER' AND rsa_public IS NOT NULL ORDER BY full_name LIMIT 500", (uid(),)))

    @app.get("/api/audit")
    def history():
        actor = uid()
        base = "SELECT a.id,a.actor_id,u.username,a.file_id,a.event_type,a.outcome,a.detail,a.created_at FROM audit_log a LEFT JOIN users u ON a.actor_id=u.id "
        if user(actor)["role"] == "ADMIN":
            return jsonify(rows(base + "ORDER BY a.created_at DESC LIMIT 500"))
        return jsonify(rows(base + "WHERE a.actor_id=? OR EXISTS(SELECT 1 FROM files f WHERE f.id=a.file_id AND f.owner_id=?) ORDER BY a.created_at DESC LIMIT 500", (actor, actor)))

    @app.get("/api/admin/users")
    def admin_users():
        admin()
        return jsonify(rows("SELECT id,username,email,full_name,organization,department,role,created_at,CASE WHEN rsa_public IS NULL THEN FALSE ELSE TRUE END AS key_ready FROM users ORDER BY created_at DESC"))

    @app.get("/api/admin/stats")
    def admin_stats():
        admin()
        return jsonify(users=scalar("SELECT COUNT(*) FROM users"), files=scalar("SELECT COUNT(*) FROM files"),
                       devices=scalar("SELECT COUNT(*) FROM devices"), events=scalar("SELECT COUNT(*) FROM audit_log"),
                       denied=scalar("SELECT COUNT(*) FROM audit_log WHERE outcome='DENIED'"))

    @app.get("/api/devices")
    def devices():
        return jsonify(rows("SELECT id,label,mode,credential_id,created_at FROM devices WHERE user_id=? ORDER BY created_at DESC", (uid(),)))

    @app.post("/api/devices/options")
    def device_options():
        actor, m = uid(), body()
        if user(actor)["role"] != "USER":
            raise ApiError("Only user accounts can enroll file encryption keys.", 403)
        mode = m.get("mode")
        if mode != "WEBAUTHN" and not (app.config["DEMO_AUTH"] and mode == "TEST"):
            raise ApiError("Unsupported device verification mode.")
        rsa = text_field(m, "rsa_public", 100, 1200)
        try:
            rsa_key(rsa)
        except Exception:
            raise ApiError("Invalid recipient encryption public key.")
        account = one("SELECT rsa_public,username FROM users WHERE id=?", (actor,))
        if account["rsa_public"] and account["rsa_public"] != rsa:
            raise ApiError("Encryption key is enrolled in a different browser. Use the original browser profile.", 403)
        enrollment = {"uid": actor, "challenge": b64(secrets.token_bytes(32)), "rsa": rsa, "label": text_field(m, "label", 2, 80),
                      "mode": mode, "expires": now() + 120000}
        execute("UPDATE web_sessions SET enrollment=? WHERE sid_hash=?", (json.dumps(enrollment), g.web_session["sid_hash"]))
        return jsonify(challenge=enrollment["challenge"], rpId=app.config["APP_RP_ID"], userId=b64(actor.encode()), username=account["username"])

    @app.post("/api/devices/complete")
    def device_complete():
        actor, m = uid(), body()
        en = json.loads(g.web_session["enrollment"]) if g.web_session["enrollment"] else None
        execute("UPDATE web_sessions SET enrollment=NULL WHERE sid_hash=?", (g.web_session["sid_hash"],))
        if not en or en["uid"] != actor or en["expires"] < now():
            raise ApiError("Enrollment expired. Start again.", 403, commit=True)
        credential, count = None, 0
        try:
            if en["mode"] == "WEBAUTHN":
                credential, pub, count = register_webauthn(m, en["challenge"], app.config["APP_ORIGIN"], app.config["APP_RP_ID"])
            else:
                pub = m["device_public"]
                verify_signature(ec_key(pub), unb64(en["challenge"]), unb64(m["signature"]), raw=True)
        except Exception:
            audit(actor, None, "DEVICE_ENROLL", "DENIED", "Device proof rejected")
            raise ApiError("Device verification failed. Complete the device prompt and retry.", 403, commit=True)
        account = required(one("SELECT rsa_public FROM users WHERE id=? FOR UPDATE", (actor,)))
        if account["rsa_public"] and account["rsa_public"] != en["rsa"]:
            raise ApiError("Account encryption key already enrolled.", 403, commit=True)
        if credential and one("SELECT id FROM devices WHERE credential_id=?", (credential,)):
            raise ApiError("Credential already registered.", 400, commit=True)
        execute("UPDATE users SET rsa_public=? WHERE id=?", (en["rsa"], actor))
        device = new_id()
        execute("INSERT INTO devices(id,user_id,label,mode,credential_id,public_key,sign_count,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (device, actor, en["label"], en["mode"], credential, pub, count, now()))
        audit(actor, None, "DEVICE_ENROLL", "SUCCESS", en["mode"] + " device registered")
        return jsonify(id=device, mode=en["mode"])

    @app.get("/api/files")
    def files():
        actor = uid()
        return jsonify(rows("SELECT " + FILE_FIELDS + ", CASE WHEN f.owner_id=? THEN 'OWNED' ELSE 'RECEIVED' END AS access_type FROM files f JOIN users u ON u.id=f.owner_id JOIN file_grants g ON g.file_id=f.id AND g.version_no=f.version_no WHERE g.recipient_id=? ORDER BY f.updated_at DESC", (actor, actor)))

    @app.post("/api/files")
    def upload():
        actor = uid()
        filename, mime, plain = uploaded_file()
        fid = new_id()
        recipients = set(request.form.getlist("recipients")) | {actor}
        if len(recipients) > 51:
            raise ApiError("Maximum 50 other recipients.")
        result = encrypt_version(fid, 1, plain, recipients)
        execute("INSERT INTO files(id,owner_id,filename,media_type,size_bytes,version_no,object_key,cipher_hash,iv,master_iv,master_wrap,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fid, actor, filename, mime, len(plain), 1, result["key"], result["cipher_hash"], result["iv"], result["master_iv"], result["master_wrap"], now(), now()))
        save_grants(fid, 1, result)
        audit(actor, fid, "UPLOAD_ENCRYPT", "SUCCESS", f"{filename} · AES-256-GCM · v1 · {len(recipients)-1} recipients")
        for rec in recipients - {actor}:
            audit(rec, fid, "PERMISSION_GRANTED", "SUCCESS", "File shared by owner")
        return jsonify(id=fid, version=1, hash=result["cipher_hash"], message="File encrypted and shared.")

    @app.get("/api/files/<fid>/permissions")
    def permissions(fid):
        actor = uid()
        owner(required(one("SELECT owner_id FROM files WHERE id=?", (fid,)), "File unavailable."), actor)
        return jsonify(rows("SELECT g.recipient_id AS id,u.username,u.full_name,u.email,g.version_no FROM file_grants g JOIN users u ON u.id=g.recipient_id WHERE g.file_id=? ORDER BY u.full_name", (fid,)))

    @app.post("/api/files/<fid>/share")
    def share(fid):
        actor, m = uid(), body()
        rec = text_field(m, "recipient_id", 36, 36)
        file = lock_file(fid)
        owner(file, actor)
        if grant(fid, rec):
            raise ApiError("Recipient already has access.")
        if len(get_recipients(fid)) >= 51:
            raise ApiError("Recipient limit reached.")
        envelope = wrap(recipient_key(rec), unwrap_master(file))
        execute("INSERT INTO file_grants(file_id,recipient_id,envelope,version_no) VALUES(?,?,?,?)", (fid, rec, envelope, file["version_no"]))
        audit(actor, fid, "SHARE", "SUCCESS", "Added recipient " + rec)
        audit(rec, fid, "PERMISSION_GRANTED", "SUCCESS", "File shared by owner")
        return jsonify(message="Recipient granted access.")

    @app.post("/api/files/<fid>/revoke")
    def revoke(fid):
        actor, m = uid(), body()
        rec = text_field(m, "recipient_id", 36, 36)
        file = lock_file(fid)
        owner(file, actor)
        allowed = get_recipients(fid)
        if rec == actor or rec not in allowed:
            raise ApiError("Cannot revoke the owner or an unauthorized recipient.")
        version = replace_version(file, file["filename"], file["media_type"], current_plain(file), allowed - {rec})
        audit(actor, fid, "REVOKE_ROTATE", "SUCCESS", f"Revoked {rec}; rotated DEK and created v{version}")
        audit(rec, fid, "PERMISSION_REVOKED", "SUCCESS", "Future access removed")
        return jsonify(message="Access revoked. New version and key envelopes created.")

    @app.post("/api/files/<fid>/version")
    def update_version(fid):
        actor = uid()
        file = lock_file(fid)
        owner(file, actor)
        filename, mime, plain = uploaded_file()
        version = replace_version(file, filename, mime, plain, get_recipients(fid))
        audit(actor, fid, "UPDATE_ROTATE", "SUCCESS", f"Encrypted replacement v{version}")
        return jsonify(message="New encrypted version published.")

    @app.post("/api/files/<fid>/challenge")
    def issue_challenge(fid):
        actor, m = uid(), body()
        device_id = text_field(m, "device_id", 36, 36)
        file, access = lock_file(fid), grant(fid, actor)
        if not access or access["version_no"] != file["version_no"]:
            audit(actor, fid, "CHALLENGE_ISSUED", "DENIED", "Not authorized for current file version")
            raise ApiError("You are not authorized for this file version.", 403, commit=True)
        device = one("SELECT * FROM devices WHERE id=? AND user_id=?", (device_id, actor))
        if not device or (device["mode"] == "TEST" and not app.config["DEMO_AUTH"]):
            audit(actor, fid, "CHALLENGE_ISSUED", "DENIED", "Unregistered or disabled device")
            raise ApiError("Enroll a permitted device first.", 403, commit=True)
        execute("UPDATE challenges SET used=TRUE WHERE user_id=? AND file_id=? AND device_id=? AND used=FALSE", (actor, fid, device_id))
        cid, nonce, expires = new_id(), b64(secrets.token_bytes(32)), now() + 90000
        challenge = challenge_value(actor, fid, file["version_no"], file["cipher_hash"], device_id, nonce)
        execute("INSERT INTO challenges(id,user_id,file_id,version_no,cipher_hash,device_id,nonce,challenge,expires_at,used) VALUES(?,?,?,?,?,?,?,?,?,FALSE)",
                (cid, actor, fid, file["version_no"], file["cipher_hash"], device_id, nonce, challenge, expires))
        audit(actor, fid, "CHALLENGE_ISSUED", "SUCCESS", f"Single-use challenge for v{file['version_no']}")
        return jsonify(id=cid, challenge=challenge, nonce=nonce, version=file["version_no"], cipher_hash=file["cipher_hash"],
                       expires_at=expires, mode=device["mode"], rpId=app.config["APP_RP_ID"], file_id=fid, device_id=device_id, credential_id=device["credential_id"])

    @app.post("/api/files/<fid>/authorize")
    def authorize(fid):
        actor, m = uid(), body()
        cid = text_field(m, "challenge_id", 36, 36)
        file = lock_file(fid)
        c = one("SELECT * FROM challenges WHERE id=? AND file_id=? AND user_id=? FOR UPDATE", (cid, fid, actor))
        def denied(message):
            audit(actor, fid, "AUTHORIZE", "DENIED", message)
            raise ApiError(message, 403, commit=True)
        if not c:
            denied("Unknown authorization challenge.")
        if c["used"]:
            denied("Challenge already used or invalidated. Request a new challenge.")
        execute("UPDATE challenges SET used=TRUE WHERE id=?", (cid,))
        if c["expires_at"] < now():
            denied("Challenge expired. Request a new challenge.")
        access = grant(fid, actor)
        v = file["version_no"]
        if not access or access["version_no"] != v or c["version_no"] != v or c["cipher_hash"] != file["cipher_hash"]:
            denied("File version or permission changed.")
        device = one("SELECT * FROM devices WHERE id=? AND user_id=? FOR UPDATE", (c["device_id"], actor))
        if not device:
            denied("Device not registered.")
        expected = challenge_value(actor, fid, v, file["cipher_hash"], device["id"], c["nonce"])
        if not hmac.compare_digest(expected, c["challenge"]):
            denied("Challenge binding failed.")
        try:
            if device["mode"] == "WEBAUTHN":
                counter = verify_webauthn(m, expected, app.config["APP_ORIGIN"], app.config["APP_RP_ID"], device)
                execute("UPDATE devices SET sign_count=? WHERE id=?", (counter, device["id"]))
            elif app.config["DEMO_AUTH"] and device["mode"] == "TEST":
                verify_signature(ec_key(device["public_key"]), unb64(expected), unb64(m["signature"]), raw=True)
            else:
                raise ValueError("Unsupported mode")
        except Exception:
            denied("Device proof rejected. Request another challenge.")
        try:
            enc = current_cipher(file)
        except Exception:
            denied("Ciphertext unavailable or integrity check failed.")
        audit(actor, fid, "AUTHORIZE", "SUCCESS", f"Validated {device['mode']} proof for v{v}")
        audit(actor, fid, "KEY_RELEASE_DOWNLOAD", "SUCCESS", "Released current key envelope and ciphertext; local decryption not observed by server.")
        return jsonify(file_id=fid, filename=file["filename"], media_type=file["media_type"], version=v, cipher_hash=file["cipher_hash"],
                       iv=file["iv"], envelope=access["envelope"], ciphertext=b64(enc))

    return app

if __name__ == "__main__":
    app = create_app()
    print(f"ChiperAura · {app.config['DB_ENGINE'].upper()} · {app.config['STORAGE_MODE']} storage")
    print("Open " + app.config["APP_ORIGIN"] + " in Chrome or Edge.")
    app.run(host=app.config["BIND_ADDRESS"], port=app.config["PORT"], debug=False, threaded=True)
