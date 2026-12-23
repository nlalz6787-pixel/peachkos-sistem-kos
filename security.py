"""
Modul Keamanan (Security Hardening) untuk PeachKos.
Menerapkan:
1. Authentication & Password Hashing (Werkzeug PBKDF2/scrypt)
2. Authorization / RBAC (ADMIN vs USER) & Least Privilege
3. CSRF Protection & Security Headers
4. Zero Trust Monitoring / Audit Logging
5. Secret & Container Runtime Security Verification
"""

import getpass
import os
import re
import secrets
from functools import wraps
from flask import abort, flash, g, redirect, render_template, request, session, url_for
from config import Config
from database import get_db


# Security Audit Matrix (sesuai Bagian H pedoman tugas)
SECURITY_AUDIT_MATRIX = [
    {
        "no": 1,
        "asset": "User Account",
        "threat": "Credential theft / Brute-force",
        "vulnerability": "Password lemah atau tersimpan plaintext",
        "risk": "High",
        "control": "Password hashing (scrypt/PBKDF2), password policy, session HttpOnly",
        "status": "Fixed",
    },
    {
        "no": 2,
        "asset": "Database SQLite",
        "threat": "Unauthorized access & SQL Injection",
        "vulnerability": "Tidak ada authorization & query tidak terparameterisasi",
        "risk": "High",
        "control": "RBAC (ADMIN/USER), Least Privilege, Parameterized SQL queries",
        "status": "Fixed",
    },
    {
        "no": 3,
        "asset": "Source Code",
        "threat": "Secret leakage",
        "vulnerability": "Password & SECRET_KEY ditulis langsung (hard-code)",
        "risk": "High",
        "control": "Environment Variables (.env / docker --env-file) + .dockerignore",
        "status": "Fixed",
    },
    {
        "no": 4,
        "asset": "Docker Container",
        "threat": "Privilege escalation",
        "vulnerability": "Container berjalan sebagai root user",
        "risk": "Medium",
        "control": "Non-root user (appuser), slim base image, no-new-privileges",
        "status": "Fixed",
    },
    {
        "no": 5,
        "asset": "Web Routes & Form",
        "threat": "Unauthorized operation & CSRF",
        "vulnerability": "Access control lemah pada endpoint CRUD & /admin",
        "risk": "High",
        "control": "Server-side @role_required('ADMIN'), CSRF token, Audit Logging",
        "status": "Fixed",
    },
]


def validate_password_policy(password):
    """Memastikan password memenuhi kebijakan minimal: >= 8 karakter, ada huruf dan angka."""
    if not password or len(password) < 8:
        return False, "Password minimal harus 8 karakter."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return False, "Password harus mengandung kombinasi huruf dan angka."
    return True, ""


def get_csrf_token():
    """Menghasilkan CSRF token unik per session."""
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]


def verify_csrf_token():
    """Memvalidasi CSRF token pada semua request POST."""
    if request.method == "POST":
        token = session.get("_csrf_token")
        form_token = request.form.get("csrf_token")
        if not token or not form_token or not secrets.compare_digest(token, form_token):
            log_audit(
                action="CSRF_CHECK",
                target=request.path,
                status="DENIED",
                details="CSRF token tidak valid atau hilang",
            )
            abort(403)


def log_audit(action, target, status, details="", username=None, role=None):
    """Mencatat setiap aktivitas penting dan penolakan akses ke tabel audit_logs."""
    try:
        db = get_db()
        actor = username or (g.current_user["username"] if getattr(g, "current_user", None) else "anonymous")
        actor_role = role or (g.current_user["role"] if getattr(g, "current_user", None) else "GUEST")
        ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1")
        db.execute(
            """
            INSERT INTO audit_logs (username, role, action, target, status, ip_address, details)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (actor, actor_role, action, target, status, ip_addr, details),
        )
        db.commit()
    except Exception:
        # Jangan gagalkan respons utama jika logging mengalami gangguan
        pass


def load_logged_in_user():
    """Memuat data user aktif pada setiap request (Zero Trust: verifikasi ulang di setiap request)."""
    user_id = session.get("user_id")
    if user_id is None:
        g.current_user = None
        return

    db = get_db()
    user = db.execute(
        "SELECT id, username, full_name, role, is_active FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()

    if user is None or not user["is_active"]:
        session.clear()
        g.current_user = None
        return

    g.current_user = user


def login_required(view):
    """Decorator untuk memastikan pengguna sudah login."""
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.current_user is None:
            flash("Silakan login terlebih dahulu untuk mengakses aplikasi.", "warning")
            return redirect(url_for("login"))
        return view(**kwargs)

    return wrapped_view


def role_required(*allowed_roles):
    """
    Decorator RBAC untuk membatasi akses endpoint berdasarkan role.
    Jika role tidak sesuai, catat di audit_logs dan kembalikan halaman 403 ACCESS DENIED.
    """
    def decorator(view):
        @wraps(view)
        def wrapped_view(**kwargs):
            if g.current_user is None:
                flash("Silakan login terlebih dahulu.", "warning")
                return redirect(url_for("login"))

            if g.current_user["role"] not in allowed_roles:
                log_audit(
                    action="ACCESS_CONTROL",
                    target=request.path,
                    status="DENIED",
                    details=f"Role {g.current_user['role']} mencoba mengakses endpoint khusus {allowed_roles}",
                )
                return (
                    render_template(
                        "403.html",
                        required_roles=", ".join(allowed_roles),
                        current_role=g.current_user["role"],
                        requested_path=request.path,
                    ),
                    403,
                )
            return view(**kwargs)

        return wrapped_view

    return decorator


def mask_id_number(id_number):
    """
    Prinsip Least Privilege:
    Role USER hanya melihat sebagian digit NIK yang disamarkan, sedangkan ADMIN melihat penuh.
    """
    if g.current_user and g.current_user["role"] == "ADMIN":
        return id_number
    if not id_number or len(id_number) <= 6:
        return "******"
    return f"{id_number[:4]}{'*' * (len(id_number) - 6)}{id_number[-2:]}"


def apply_security_headers(response):
    """Menambahkan HTTP Security Headers ke setiap respons."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:;"
    )
    if response.mimetype == "text/html":
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


def get_runtime_security_info():
    """Mengambil status keamanan runtime (OS user, secret source, container check)."""
    try:
        current_os_user = getpass.getuser()
    except Exception:
        current_os_user = os.environ.get("USER", "unknown")

    uid = os.geteuid() if hasattr(os, "geteuid") else None
    is_non_root = (uid != 0) if uid is not None else (current_os_user.lower() != "root")

    return {
        "os_user": current_os_user,
        "uid": uid if uid is not None else "Windows-Local",
        "is_non_root": is_non_root,
        "secret_from_env": Config.SECRET_FROM_ENV,
        "in_docker": os.path.exists("/.dockerenv"),
        "session_httponly": Config.SESSION_COOKIE_HTTPONLY,
        "session_samesite": Config.SESSION_COOKIE_SAMESITE,
        "rbac_enabled": True,
        "csrf_enabled": True,
    }

