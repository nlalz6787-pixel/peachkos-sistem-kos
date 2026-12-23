"""
Aplikasi Utama PeachKos — Sistem Manajemen Kos Aman (Secure Containerized Application).
Teknologi: Python + Flask + SQLite + Docker.

Anda dapat mengubah atau menambah fitur dengan mengedit route di bawah ini
atau memodifikasi template di folder templates/ dan tampilan di static/css/style.css.
"""

from datetime import date, timedelta
from flask import Flask, flash, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from config import Config, calculate_room_package
from database import close_db, get_db, init_db, sync_room_status
from security import (
    SECURITY_AUDIT_MATRIX,
    apply_security_headers,
    get_csrf_token,
    get_runtime_security_info,
    load_logged_in_user,
    log_audit,
    login_required,
    mask_id_number,
    role_required,
    validate_password_policy,
    verify_csrf_token,
)


def create_app(test_config=None):
    """Factory function untuk membuat instance aplikasi Flask."""
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
        Config.DATABASE_PATH = app.config.get("DATABASE_PATH", Config.DATABASE_PATH)

    app.permanent_session_lifetime = timedelta(
        minutes=Config.PERMANENT_SESSION_LIFETIME_MINUTES
    )

    # Inisialisasi database saat startup
    with app.app_context():
        init_db()

    # Lifecycle hooks
    app.teardown_appcontext(close_db)

    @app.before_request
    def before_request_security():
        load_logged_in_user()
        if request.endpoint != "health_check":
            verify_csrf_token()

    @app.after_request
    def after_request_security(response):
        return apply_security_headers(response)

    # Context processor agar variabel global tersedia di semua template HTML
    @app.context_processor
    def inject_globals():
        return {
            "app_name": Config.APP_NAME,
            "app_tagline": Config.APP_TAGLINE,
            "current_user": getattr(g, "current_user", None),
            "csrf_token": get_csrf_token,
            "mask_id_number": mask_id_number,
        }

    # Filter format Rupiah untuk tampilan harga & nominal
    @app.template_filter("rupiah")
    def format_rupiah(value):
        try:
            amount = int(value or 0)
            return f"Rp {amount:,.0f}".replace(",", ".")
        except (ValueError, TypeError):
            return "Rp 0"

    # =========================================================================
    # 1. HEALTH CHECK & AUTHENTICATION
    # =========================================================================

    @app.route("/health")
    def health_check():
        """Endpoint healthcheck untuk Docker container."""
        return jsonify({"status": "ok", "app": Config.APP_NAME}), 200

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.current_user is not None:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            db = get_db()
            user = db.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()

            if user is None or not check_password_hash(user["password_hash"], password):
                log_audit(
                    action="LOGIN",
                    target="/login",
                    status="FAILED",
                    details="Username atau password salah",
                    username=username or "unknown",
                    role="GUEST",
                )
                flash("Username atau password salah. Silakan coba lagi.", "danger")
                return render_template("login.html"), 401

            if not user["is_active"]:
                log_audit(
                    action="LOGIN",
                    target="/login",
                    status="DENIED",
                    details="Akun nonaktif mencoba login",
                    username=user["username"],
                    role=user["role"],
                )
                flash("Akun Anda sedang dinonaktifkan oleh Admin.", "danger")
                return render_template("login.html"), 403

            # Regenerasi session agar aman dari session fixation
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["_csrf_token"] = get_csrf_token()

            log_audit(
                action="LOGIN",
                target="/login",
                status="SUCCESS",
                details=f"Berhasil login sebagai {user['role']}",
                username=user["username"],
                role=user["role"],
            )
            flash(f"Selamat datang kembali, {user['full_name']}!", "success")
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        log_audit(
            action="LOGOUT",
            target="/logout",
            status="SUCCESS",
            details="User keluar dari sesi",
        )
        session.clear()
        flash("Anda telah keluar dari aplikasi dengan aman.", "info")
        return redirect(url_for("login"))

    # =========================================================================
    # 2. DASHBOARD UTAMA
    # =========================================================================

    @app.route("/")
    @login_required
    def dashboard():
        db = get_db()
        room_stats = db.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'Tersedia' THEN 1 ELSE 0 END) AS available,
                SUM(CASE WHEN status = 'Terisi' THEN 1 ELSE 0 END) AS occupied,
                SUM(CASE WHEN status = 'Perbaikan' THEN 1 ELSE 0 END) AS maintenance
            FROM rooms
            """
        ).fetchone()

        active_tenants = db.execute(
            "SELECT COUNT(*) FROM tenants WHERE status = 'Aktif'"
        ).fetchone()[0]

        payment_stats = db.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN status = 'Lunas' THEN amount ELSE 0 END), 0) AS total_paid,
                SUM(CASE WHEN status = 'Belum Lunas' THEN 1 ELSE 0 END) AS unpaid_count
            FROM payments
            """
        ).fetchone()

        recent_payments = db.execute(
            """
            SELECT p.*, t.full_name AS tenant_name, r.room_number
            FROM payments p
            JOIN tenants t ON p.tenant_id = t.id
            LEFT JOIN rooms r ON p.room_id = r.id
            ORDER BY p.id DESC
            LIMIT 5
            """
        ).fetchall()

        rooms_preview = db.execute(
            "SELECT * FROM rooms ORDER BY room_number ASC LIMIT 6"
        ).fetchall()

        occupancy_rate = 0
        if room_stats["total"] and room_stats["total"] > 0:
            occupancy_rate = round(((room_stats["occupied"] or 0) / room_stats["total"]) * 100)

        return render_template(
            "dashboard.html",
            room_stats=room_stats,
            active_tenants=active_tenants,
            payment_stats=payment_stats,
            recent_payments=recent_payments,
            rooms_preview=rooms_preview,
            occupancy_rate=occupancy_rate,
        )

    # =========================================================================
    # 3. MANAJEMEN KAMAR (CRUD: Lihat, Tambah, Edit, Hapus)
    # =========================================================================

    @app.route("/rooms")
    @login_required
    def rooms_list():
        db = get_db()
        search = request.args.get("q", "").strip()
        status_filter = request.args.get("status", "").strip()

        query = "SELECT * FROM rooms WHERE 1=1"
        params = []

        if search:
            query += " AND (room_number LIKE ? OR room_type LIKE ? OR facilities LIKE ?)"
            like_val = f"%{search}%"
            params.extend([like_val, like_val, like_val])

        if status_filter:
            query += " AND status = ?"
            params.append(status_filter)

        query += " ORDER BY room_number ASC"
        rooms = db.execute(query, params).fetchall()
        return render_template(
            "rooms/list.html",
            rooms=rooms,
            search=search,
            status_filter=status_filter,
        )

    @app.route("/rooms/add", methods=["GET", "POST"])
    @role_required("ADMIN")
    def rooms_add():
        if request.method == "POST":
            room_number = request.form.get("room_number", "").strip().upper()
            room_type = request.form.get("room_type", "Standar").strip()
            floor = request.form.get("floor", "1").strip()
            is_maintenance = request.form.get("is_maintenance") == "1"
            notes = request.form.get("notes", "").strip()

            if not room_number:
                flash("Nomor kamar wajib diisi.", "danger")
                return render_template(
                    "rooms/form.html",
                    room=request.form,
                    mode="add",
                    room_packages=Config.ROOM_PACKAGES,
                    floor_surcharge=Config.FLOOR_SURCHARGE,
                )

            try:
                floor_int = int(floor)
                if floor_int < 1:
                    raise ValueError
            except ValueError:
                flash("Lantai harus berupa angka minimal 1.", "danger")
                return render_template(
                    "rooms/form.html",
                    room=request.form,
                    mode="add",
                    room_packages=Config.ROOM_PACKAGES,
                    floor_surcharge=Config.FLOOR_SURCHARGE,
                )

            db = get_db()
            existing = db.execute(
                "SELECT id FROM rooms WHERE room_number = ?", (room_number,)
            ).fetchone()
            if existing:
                flash(f"Kamar {room_number} sudah terdaftar.", "danger")
                return render_template(
                    "rooms/form.html",
                    room=request.form,
                    mode="add",
                    room_packages=Config.ROOM_PACKAGES,
                    floor_surcharge=Config.FLOOR_SURCHARGE,
                )

            pkg = calculate_room_package(room_type, floor_int)
            initial_status = "Perbaikan" if is_maintenance else "Tersedia"

            db.execute(
                """
                INSERT INTO rooms (room_number, room_type, floor, monthly_price, facilities, status, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    room_number,
                    pkg["room_type"],
                    pkg["floor"],
                    pkg["monthly_price"],
                    pkg["facilities"],
                    initial_status,
                    notes,
                ),
            )
            db.commit()
            log_audit("CREATE_ROOM", f"/rooms/{room_number}", "SUCCESS", f"Menambah kamar {room_number} ({pkg['room_type']} Lt.{pkg['floor']})")
            flash(f"Kamar {room_number} berhasil ditambahkan dengan harga otomatis!", "success")
            return redirect(url_for("rooms_list"))

        return render_template(
            "rooms/form.html",
            room=None,
            mode="add",
            room_packages=Config.ROOM_PACKAGES,
            floor_surcharge=Config.FLOOR_SURCHARGE,
        )

    @app.route("/rooms/<int:room_id>/edit", methods=["GET", "POST"])
    @role_required("ADMIN")
    def rooms_edit(room_id):
        db = get_db()
        room = db.execute("SELECT * FROM rooms WHERE id = ?", (room_id,)).fetchone()
        if room is None:
            flash("Data kamar tidak ditemukan.", "danger")
            return redirect(url_for("rooms_list"))

        active_tenant = db.execute(
            "SELECT id, full_name FROM tenants WHERE room_id = ? AND status = 'Aktif'",
            (room_id,),
        ).fetchone()

        if request.method == "POST":
            room_number = request.form.get("room_number", "").strip().upper()
            room_type = request.form.get("room_type", "Standar").strip()
            floor = request.form.get("floor", "1").strip()
            is_maintenance = request.form.get("is_maintenance") == "1"
            notes = request.form.get("notes", "").strip()

            if not room_number:
                flash("Nomor kamar wajib diisi.", "danger")
                return render_template(
                    "rooms/form.html",
                    room=request.form,
                    mode="edit",
                    room_id=room_id,
                    active_tenant=active_tenant,
                    room_packages=Config.ROOM_PACKAGES,
                    floor_surcharge=Config.FLOOR_SURCHARGE,
                )

            try:
                floor_int = int(floor)
                if floor_int < 1:
                    raise ValueError
            except ValueError:
                flash("Lantai harus berupa angka minimal 1.", "danger")
                return render_template(
                    "rooms/form.html",
                    room=request.form,
                    mode="edit",
                    room_id=room_id,
                    active_tenant=active_tenant,
                    room_packages=Config.ROOM_PACKAGES,
                    floor_surcharge=Config.FLOOR_SURCHARGE,
                )

            duplicate = db.execute(
                "SELECT id FROM rooms WHERE room_number = ? AND id != ?",
                (room_number, room_id),
            ).fetchone()
            if duplicate:
                flash(f"Nomor kamar {room_number} sudah digunakan kamar lain.", "danger")
                return render_template(
                    "rooms/form.html",
                    room=request.form,
                    mode="edit",
                    room_id=room_id,
                    active_tenant=active_tenant,
                    room_packages=Config.ROOM_PACKAGES,
                    floor_surcharge=Config.FLOOR_SURCHARGE,
                )

            pkg = calculate_room_package(room_type, floor_int)
            db.execute(
                """
                UPDATE rooms
                SET room_number = ?, room_type = ?, floor = ?, monthly_price = ?,
                    facilities = ?, notes = ?, updated_at = datetime('now', 'localtime')
                WHERE id = ?
                """,
                (
                    room_number,
                    pkg["room_type"],
                    pkg["floor"],
                    pkg["monthly_price"],
                    pkg["facilities"],
                    notes,
                    room_id,
                ),
            )
            sync_room_status(db, room_id, maintenance=is_maintenance)
            db.commit()
            log_audit("UPDATE_ROOM", f"/rooms/{room_id}", "SUCCESS", f"Mengubah data kamar {room_number}")
            flash(f"Data kamar {room_number} berhasil diperbarui!", "success")
            return redirect(url_for("rooms_list"))

        return render_template(
            "rooms/form.html",
            room=room,
            mode="edit",
            room_id=room_id,
            active_tenant=active_tenant,
            room_packages=Config.ROOM_PACKAGES,
            floor_surcharge=Config.FLOOR_SURCHARGE,
        )

    @app.route("/rooms/<int:room_id>/delete", methods=["POST"])
    @role_required("ADMIN")
    def rooms_delete(room_id):
        db = get_db()
        room = db.execute("SELECT * FROM rooms WHERE id = ?", (room_id,)).fetchone()
        if room is None:
            flash("Kamar tidak ditemukan.", "danger")
            return redirect(url_for("rooms_list"))

        db.execute("DELETE FROM rooms WHERE id = ?", (room_id,))
        db.commit()
        log_audit("DELETE_ROOM", f"/rooms/{room_id}", "SUCCESS", f"Menghapus kamar {room['room_number']}")
        flash(f"Kamar {room['room_number']} berhasil dihapus.", "info")
        return redirect(url_for("rooms_list"))

    # =========================================================================
    # 4. MANAJEMEN PENGHUNI (CRUD: Lihat, Tambah, Edit, Hapus)
    # =========================================================================

    @app.route("/tenants")
    @login_required
    def tenants_list():
        db = get_db()
        search = request.args.get("q", "").strip()
        status_filter = request.args.get("status", "").strip()

        query = """
            SELECT t.*, r.room_number, r.room_type, r.floor, r.monthly_price
            FROM tenants t
            LEFT JOIN rooms r ON t.room_id = r.id
            WHERE 1=1
        """
        params = []

        if search:
            query += " AND (t.full_name LIKE ? OR t.age_group LIKE ? OR r.room_number LIKE ?)"
            like_val = f"%{search}%"
            params.extend([like_val, like_val, like_val])

        if status_filter:
            query += " AND t.status = ?"
            params.append(status_filter)

        query += " ORDER BY t.status ASC, t.full_name ASC"
        tenants = db.execute(query, params).fetchall()
        return render_template(
            "tenants/list.html",
            tenants=tenants,
            search=search,
            status_filter=status_filter,
        )

    def _get_rooms_with_occupancy(db):
        """Mengambil semua kamar beserta info penghuni aktif agar kamar terisi tidak bisa dipilih lagi."""
        return db.execute(
            """
            SELECT r.*, t.id AS active_tenant_id, t.full_name AS active_tenant_name
            FROM rooms r
            LEFT JOIN tenants t ON t.room_id = r.id AND t.status = 'Aktif'
            ORDER BY r.room_number ASC
            """
        ).fetchall()

    def _render_tenant_form(tenant, rooms, mode, tenant_id=None):
        return render_template(
            "tenants/form.html",
            tenant=tenant,
            rooms=rooms,
            mode=mode,
            tenant_id=tenant_id,
            age_groups=Config.AGE_GROUPS,
        )

    @app.route("/tenants/add", methods=["GET", "POST"])
    @role_required("ADMIN")
    def tenants_add():
        db = get_db()
        rooms = _get_rooms_with_occupancy(db)

        if request.method == "POST":
            full_name = request.form.get("full_name", "").strip()
            age_group = request.form.get("age_group", "").strip()
            room_id_raw = request.form.get("room_id", "").strip()
            move_in_date = request.form.get("move_in_date", "").strip() or date.today().isoformat()
            status = request.form.get("status", "Aktif").strip()

            if not full_name or age_group not in Config.AGE_GROUPS:
                flash("Nama lengkap dan kisaran umur yang valid wajib diisi.", "danger")
                return _render_tenant_form(request.form, rooms, "add")

            if status == "Aktif" and not room_id_raw:
                flash("Pilih nomor kamar untuk penghuni berstatus Aktif.", "danger")
                return _render_tenant_form(request.form, rooms, "add")

            room_id = int(room_id_raw) if room_id_raw else None
            if room_id and status == "Aktif":
                room_row = db.execute("SELECT room_number, status FROM rooms WHERE id = ?", (room_id,)).fetchone()
                if room_row is None:
                    flash("Kamar yang dipilih tidak ditemukan.", "danger")
                    return _render_tenant_form(request.form, rooms, "add")
                if room_row["status"] == "Perbaikan":
                    flash(f"Kamar {room_row['room_number']} sedang dalam perbaikan dan tidak dapat dipilih.", "danger")
                    return _render_tenant_form(request.form, rooms, "add")
                occupant = db.execute(
                    "SELECT id, full_name FROM tenants WHERE room_id = ? AND status = 'Aktif'",
                    (room_id,),
                ).fetchone()
                if occupant:
                    flash(
                        f"Kamar {room_row['room_number']} sudah dihuni oleh {occupant['full_name']} dan tidak dapat dipilih.",
                        "danger",
                    )
                    return _render_tenant_form(request.form, rooms, "add")

            db.execute(
                """
                INSERT INTO tenants (full_name, age_group, room_id, move_in_date, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                (full_name, age_group, room_id, move_in_date, status),
            )

            if room_id:
                sync_room_status(db, room_id)

            db.commit()
            log_audit("CREATE_TENANT", "/tenants/add", "SUCCESS", f"Menambah penghuni {full_name}")
            flash(f"Penghuni {full_name} berhasil ditambahkan!", "success")
            return redirect(url_for("tenants_list"))

        return _render_tenant_form({"move_in_date": date.today().isoformat()}, rooms, "add")

    @app.route("/tenants/<int:tenant_id>/edit", methods=["GET", "POST"])
    @role_required("ADMIN")
    def tenants_edit(tenant_id):
        db = get_db()
        tenant = db.execute("SELECT * FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
        if tenant is None:
            flash("Data penghuni tidak ditemukan.", "danger")
            return redirect(url_for("tenants_list"))

        rooms = _get_rooms_with_occupancy(db)

        if request.method == "POST":
            full_name = request.form.get("full_name", "").strip()
            age_group = request.form.get("age_group", "").strip()
            room_id_raw = request.form.get("room_id", "").strip()
            move_in_date = request.form.get("move_in_date", "").strip()
            status = request.form.get("status", "Aktif").strip()

            if not full_name or age_group not in Config.AGE_GROUPS:
                flash("Nama lengkap dan kisaran umur yang valid wajib diisi.", "danger")
                return _render_tenant_form(request.form, rooms, "edit", tenant_id)

            if status == "Aktif" and not room_id_raw:
                flash("Pilih nomor kamar untuk penghuni berstatus Aktif.", "danger")
                return _render_tenant_form(request.form, rooms, "edit", tenant_id)

            old_room_id = tenant["room_id"]
            new_room_id = int(room_id_raw) if room_id_raw else None

            if new_room_id and status == "Aktif":
                room_row = db.execute("SELECT room_number, status FROM rooms WHERE id = ?", (new_room_id,)).fetchone()
                if room_row is None:
                    flash("Kamar yang dipilih tidak ditemukan.", "danger")
                    return _render_tenant_form(request.form, rooms, "edit", tenant_id)
                if room_row["status"] == "Perbaikan":
                    flash(f"Kamar {room_row['room_number']} sedang dalam perbaikan.", "danger")
                    return _render_tenant_form(request.form, rooms, "edit", tenant_id)
                occupant = db.execute(
                    "SELECT id, full_name FROM tenants WHERE room_id = ? AND status = 'Aktif' AND id != ?",
                    (new_room_id, tenant_id),
                ).fetchone()
                if occupant:
                    flash(
                        f"Kamar {room_row['room_number']} sudah dihuni oleh {occupant['full_name']} dan tidak dapat dipilih.",
                        "danger",
                    )
                    return _render_tenant_form(request.form, rooms, "edit", tenant_id)

            # Jika penghuni keluar, lepaskan keterikatan kamar agar kamar langsung kembali Tersedia
            final_room_id = new_room_id if status == "Aktif" else None

            db.execute(
                """
                UPDATE tenants
                SET full_name = ?, age_group = ?, room_id = ?, move_in_date = ?,
                    status = ?, updated_at = datetime('now', 'localtime')
                WHERE id = ?
                """,
                (full_name, age_group, final_room_id, move_in_date, status, tenant_id),
            )

            if old_room_id:
                sync_room_status(db, old_room_id)
            if final_room_id and final_room_id != old_room_id:
                sync_room_status(db, final_room_id)

            db.commit()
            log_audit("UPDATE_TENANT", f"/tenants/{tenant_id}", "SUCCESS", f"Mengubah data penghuni {full_name}")
            flash(f"Data penghuni {full_name} berhasil diperbarui!", "success")
            return redirect(url_for("tenants_list"))

        return _render_tenant_form(tenant, rooms, "edit", tenant_id)

    @app.route("/tenants/<int:tenant_id>/delete", methods=["POST"])
    @role_required("ADMIN")
    def tenants_delete(tenant_id):
        db = get_db()
        tenant = db.execute("SELECT * FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
        if tenant is None:
            flash("Penghuni tidak ditemukan.", "danger")
            return redirect(url_for("tenants_list"))

        room_id = tenant["room_id"]
        db.execute("DELETE FROM tenants WHERE id = ?", (tenant_id,))

        if room_id:
            sync_room_status(db, room_id)

        db.commit()
        log_audit("DELETE_TENANT", f"/tenants/{tenant_id}", "SUCCESS", f"Menghapus penghuni {tenant['full_name']}")
        flash(f"Penghuni {tenant['full_name']} berhasil dihapus.", "info")
        return redirect(url_for("tenants_list"))

    # =========================================================================
    # 5. MANAJEMEN PEMBAYARAN (CRUD: Lihat, Tambah, Edit, Hapus)
    # =========================================================================

    @app.route("/payments")
    @login_required
    def payments_list():
        db = get_db()
        status_filter = request.args.get("status", "").strip()
        month_filter = request.args.get("month", "").strip()
        method_filter = request.args.get("method", "").strip()

        query = """
            SELECT p.*, t.full_name AS tenant_name, r.room_number
            FROM payments p
            JOIN tenants t ON p.tenant_id = t.id
            LEFT JOIN rooms r ON p.room_id = r.id
            WHERE 1=1
        """
        params = []

        if status_filter:
            query += " AND p.status = ?"
            params.append(status_filter)

        if month_filter:
            query += " AND p.billing_month = ?"
            params.append(month_filter)

        if method_filter:
            query += " AND p.method = ?"
            params.append(method_filter)

        query += " ORDER BY p.payment_date DESC, p.id DESC"
        payments = db.execute(query, params).fetchall()
        total_filtered = sum(p["amount"] for p in payments if p["status"] == "Lunas")

        method_summary = {
            "Transfer": {"count": 0, "total": 0},
            "QRIS": {"count": 0, "total": 0},
            "Tunai": {"count": 0, "total": 0},
        }
        for p in payments:
            if p["method"] in method_summary:
                method_summary[p["method"]]["count"] += 1
                if p["status"] == "Lunas":
                    method_summary[p["method"]]["total"] += p["amount"]

        return render_template(
            "payments/list.html",
            payments=payments,
            status_filter=status_filter,
            month_filter=month_filter,
            method_filter=method_filter,
            total_filtered=total_filtered,
            method_summary=method_summary,
        )

    def _get_tenants_for_payment(db):
        """Mengambil daftar penghuni beserta detail kamar & harga sewanya."""
        return db.execute(
            """
            SELECT t.id, t.full_name, t.status, t.room_id,
                   r.room_number, r.room_type, r.floor, r.monthly_price, r.facilities
            FROM tenants t
            LEFT JOIN rooms r ON t.room_id = r.id
            ORDER BY t.status ASC, t.full_name ASC
            """
        ).fetchall()

    @app.route("/payments/add", methods=["GET", "POST"])
    @role_required("ADMIN")
    def payments_add():
        db = get_db()
        tenants = _get_tenants_for_payment(db)

        if request.method == "POST":
            tenant_id = request.form.get("tenant_id", "").strip()
            billing_month = request.form.get("billing_month", "").strip()
            payment_date = request.form.get("payment_date", "").strip() or date.today().isoformat()
            method = request.form.get("method", "Transfer").strip()
            status = request.form.get("status", "Lunas").strip()
            notes = request.form.get("notes", "").strip()

            if not tenant_id or not billing_month:
                flash("Penghuni dan bulan tagihan wajib diisi.", "danger")
                return render_template("payments/form.html", payment=request.form, tenants=tenants, mode="add")

            try:
                tenant_id_int = int(tenant_id)
            except ValueError:
                flash("Data penghuni tidak valid.", "danger")
                return render_template("payments/form.html", payment=request.form, tenants=tenants, mode="add")

            tenant = db.execute(
                """
                SELECT t.id, t.full_name, t.room_id, r.room_number, r.monthly_price
                FROM tenants t
                LEFT JOIN rooms r ON t.room_id = r.id
                WHERE t.id = ?
                """,
                (tenant_id_int,),
            ).fetchone()
            if tenant is None:
                flash("Penghuni tidak ditemukan.", "danger")
                return render_template("payments/form.html", payment=request.form, tenants=tenants, mode="add")

            if tenant["room_id"] is None or tenant["monthly_price"] is None:
                flash(
                    f"Penghuni {tenant['full_name']} belum memiliki kamar. Pilih kamar di Data Penghuni terlebih dahulu.",
                    "danger",
                )
                return render_template("payments/form.html", payment=request.form, tenants=tenants, mode="add")

            # Harga sewa otomatis mengikuti harga kamar penghuni di database
            amount_int = int(tenant["monthly_price"])

            db.execute(
                """
                INSERT INTO payments (tenant_id, room_id, billing_month, amount, payment_date, method, status, notes, recorded_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id_int,
                    tenant["room_id"],
                    billing_month,
                    amount_int,
                    payment_date,
                    method,
                    status,
                    notes,
                    g.current_user["username"],
                ),
            )
            db.commit()
            log_audit(
                "CREATE_PAYMENT",
                "/payments/add",
                "SUCCESS",
                f"Mencatat pembayaran {tenant['full_name']} - Kamar {tenant['room_number']} ({billing_month})",
            )
            flash("Catatan pembayaran berhasil ditambahkan sesuai harga kamar!", "success")
            return redirect(url_for("payments_list"))

        default_payment = {
            "billing_month": date.today().strftime("%Y-%m"),
            "payment_date": date.today().isoformat(),
        }
        return render_template("payments/form.html", payment=default_payment, tenants=tenants, mode="add")

    @app.route("/payments/<int:payment_id>/edit", methods=["GET", "POST"])
    @role_required("ADMIN")
    def payments_edit(payment_id):
        db = get_db()
        payment = db.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()
        if payment is None:
            flash("Data pembayaran tidak ditemukan.", "danger")
            return redirect(url_for("payments_list"))

        tenants = _get_tenants_for_payment(db)

        if request.method == "POST":
            tenant_id = request.form.get("tenant_id", "").strip()
            billing_month = request.form.get("billing_month", "").strip()
            payment_date = request.form.get("payment_date", "").strip()
            method = request.form.get("method", "Transfer").strip()
            status = request.form.get("status", "Lunas").strip()
            notes = request.form.get("notes", "").strip()

            try:
                tenant_id_int = int(tenant_id)
            except ValueError:
                flash("Data penghuni tidak valid.", "danger")
                return render_template(
                    "payments/form.html",
                    payment=request.form,
                    tenants=tenants,
                    mode="edit",
                    payment_id=payment_id,
                )

            tenant = db.execute(
                """
                SELECT t.id, t.full_name, t.room_id, r.room_number, r.monthly_price
                FROM tenants t
                LEFT JOIN rooms r ON t.room_id = r.id
                WHERE t.id = ?
                """,
                (tenant_id_int,),
            ).fetchone()
            if tenant is None:
                flash("Penghuni tidak ditemukan.", "danger")
                return redirect(url_for("payments_list"))

            if tenant["room_id"] is None or tenant["monthly_price"] is None:
                flash(
                    f"Penghuni {tenant['full_name']} belum memiliki kamar. Atur kamar terlebih dahulu.",
                    "danger",
                )
                return render_template(
                    "payments/form.html",
                    payment=request.form,
                    tenants=tenants,
                    mode="edit",
                    payment_id=payment_id,
                )

            # Harga pembayaran otomatis mengikuti harga kamar yang ditempati penghuni
            amount_int = int(tenant["monthly_price"])

            db.execute(
                """
                UPDATE payments
                SET tenant_id = ?, room_id = ?, billing_month = ?, amount = ?,
                    payment_date = ?, method = ?, status = ?, notes = ?
                WHERE id = ?
                """,
                (
                    tenant_id_int,
                    tenant["room_id"],
                    billing_month,
                    amount_int,
                    payment_date,
                    method,
                    status,
                    notes,
                    payment_id,
                ),
            )
            db.commit()
            log_audit(
                "UPDATE_PAYMENT",
                f"/payments/{payment_id}",
                "SUCCESS",
                f"Mengubah pembayaran #{payment_id} ({tenant['full_name']})",
            )
            flash("Data pembayaran berhasil diperbarui sesuai harga kamar!", "success")
            return redirect(url_for("payments_list"))

        return render_template(
            "payments/form.html",
            payment=payment,
            tenants=tenants,
            mode="edit",
            payment_id=payment_id,
        )

    @app.route("/payments/<int:payment_id>/delete", methods=["POST"])
    @role_required("ADMIN")
    def payments_delete(payment_id):
        db = get_db()
        payment = db.execute("SELECT * FROM payments WHERE id = ?", (payment_id,)).fetchone()
        if payment is None:
            flash("Data pembayaran tidak ditemukan.", "danger")
            return redirect(url_for("payments_list"))

        db.execute("DELETE FROM payments WHERE id = ?", (payment_id,))
        db.commit()
        log_audit("DELETE_PAYMENT", f"/payments/{payment_id}", "SUCCESS", f"Menghapus pembayaran #{payment_id}")
        flash("Data pembayaran berhasil dihapus.", "info")
        return redirect(url_for("payments_list"))

    # =========================================================================
    # 6. ADMIN PANEL, SECURITY AUDIT MATRIX, USER MANAGEMENT & LOGS
    # (Dilindungi RBAC ketat: USER biasa akan mendapat 403 ACCESS DENIED)
    # =========================================================================

    @app.route("/admin")
    @role_required("ADMIN")
    def admin_panel():
        db = get_db()
        security_info = get_runtime_security_info()
        users_count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        denied_count = db.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE status IN ('DENIED', 'FAILED')"
        ).fetchone()[0]
        recent_logs = db.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 15"
        ).fetchall()

        return render_template(
            "admin/security.html",
            security_info=security_info,
            audit_matrix=SECURITY_AUDIT_MATRIX,
            users_count=users_count,
            denied_count=denied_count,
            recent_logs=recent_logs,
        )

    @app.route("/admin/users", methods=["GET", "POST"])
    @role_required("ADMIN")
    def admin_users():
        db = get_db()

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            full_name = request.form.get("full_name", "").strip()
            password = request.form.get("password", "")
            role = request.form.get("role", "USER").strip()

            if role not in ("ADMIN", "USER"):
                role = "USER"

            if not username or not full_name:
                flash("Username dan nama lengkap wajib diisi.", "danger")
                return redirect(url_for("admin_users"))

            valid_pw, msg = validate_password_policy(password)
            if not valid_pw:
                flash(msg, "danger")
                return redirect(url_for("admin_users"))

            existing = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            if existing:
                flash(f"Username '{username}' sudah digunakan.", "danger")
                return redirect(url_for("admin_users"))

            db.execute(
                "INSERT INTO users (username, full_name, password_hash, role) VALUES (?, ?, ?, ?)",
                (username, full_name, generate_password_hash(password), role),
            )
            db.commit()
            log_audit("CREATE_USER", "/admin/users", "SUCCESS", f"Membuat user {username} ({role})")
            flash(f"Akun {username} ({role}) berhasil dibuat.", "success")
            return redirect(url_for("admin_users"))

        users = db.execute(
            "SELECT id, username, full_name, role, is_active, created_at FROM users ORDER BY id ASC"
        ).fetchall()
        return render_template("admin/users.html", users=users)

    @app.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
    @role_required("ADMIN")
    def admin_user_toggle(user_id):
        if user_id == g.current_user["id"]:
            flash("Tidak dapat menonaktifkan akun yang sedang Anda gunakan.", "warning")
            return redirect(url_for("admin_users"))

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if user:
            new_state = 0 if user["is_active"] else 1
            db.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_state, user_id))
            db.commit()
            log_audit(
                "TOGGLE_USER",
                f"/admin/users/{user_id}",
                "SUCCESS",
                f"Mengubah status {user['username']} menjadi {'Aktif' if new_state else 'Nonaktif'}",
            )
            flash(f"Status akun {user['username']} diperbarui.", "info")
        return redirect(url_for("admin_users"))

    @app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
    @role_required("ADMIN")
    def admin_user_delete(user_id):
        if user_id == g.current_user["id"]:
            flash("Tidak dapat menghapus akun yang sedang aktif login.", "warning")
            return redirect(url_for("admin_users"))

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if user:
            db.execute("DELETE FROM users WHERE id = ?", (user_id,))
            db.commit()
            log_audit("DELETE_USER", f"/admin/users/{user_id}", "SUCCESS", f"Menghapus user {user['username']}")
            flash(f"Akun {user['username']} berhasil dihapus.", "info")
        return redirect(url_for("admin_users"))

    @app.route("/admin/logs")
    @role_required("ADMIN")
    def admin_logs():
        db = get_db()
        logs = db.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100").fetchall()
        return render_template("admin/logs.html", logs=logs)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)

