"""
Modul Database SQLite untuk PeachKos.
Mengelola koneksi SQLite, pembuatan skema tabel (users, rooms, tenants, payments, audit_logs),
serta data awal (seeding) dengan akun yang diambil dari Environment Variables.
"""

import os
import sqlite3
import time
from flask import g
from werkzeug.security import generate_password_hash
from config import Config, calculate_room_package


def get_db():
    """Membuka atau mengembalikan koneksi SQLite yang tersimpan di context request (g)."""
    if "db" not in g:
        db_dir = os.path.dirname(Config.DATABASE_PATH)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        conn = sqlite3.connect(Config.DATABASE_PATH, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(exception=None):
    """Menutup koneksi database saat request selesai."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Membuat tabel-tabel aplikasi jika belum ada, lalu mengisi data awal secara aman."""
    db_dir = os.path.dirname(Config.DATABASE_PATH)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    for attempt in range(5):
        conn = None
        try:
            conn = sqlite3.connect(Config.DATABASE_PATH, timeout=15.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 15000")
            conn.execute("PRAGMA journal_mode = WAL")
            break
        except sqlite3.OperationalError:
            if conn:
                conn.close()
            if attempt == 4:
                raise
            time.sleep(0.3)

    conn.executescript(
        """
        -- 1. Tabel Pengguna (Authentication & RBAC)
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('ADMIN', 'USER')),
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
        );

        -- 2. Tabel Kamar Kos
        CREATE TABLE IF NOT EXISTS rooms (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            room_number TEXT NOT NULL UNIQUE,
            room_type TEXT NOT NULL,
            floor INTEGER NOT NULL DEFAULT 1,
            monthly_price INTEGER NOT NULL,
            facilities TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('Tersedia', 'Terisi', 'Perbaikan')),
            notes TEXT DEFAULT '',
            updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
        );

        -- 3. Tabel Penghuni Kos
        CREATE TABLE IF NOT EXISTS tenants (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            age_group TEXT NOT NULL,
            room_id INTEGER,
            move_in_date TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('Aktif', 'Keluar')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
            FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE SET NULL
        );

        -- 4. Tabel Pembayaran Kos
        CREATE TABLE IF NOT EXISTS payments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL,
            room_id INTEGER,
            billing_month TEXT NOT NULL,
            amount INTEGER NOT NULL,
            payment_date TEXT NOT NULL,
            method TEXT NOT NULL CHECK (method IN ('Transfer', 'Tunai', 'QRIS')),
            status TEXT NOT NULL CHECK (status IN ('Lunas', 'Belum Lunas')),
            notes TEXT DEFAULT '',
            recorded_by TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
            FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
            FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE SET NULL
        );

        -- 5. Tabel Audit Log (Zero Trust Monitoring & Logging)
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('SUCCESS', 'DENIED', 'FAILED')),
            ip_address TEXT DEFAULT '127.0.0.1',
            details TEXT DEFAULT ''
        );

        -- 6. Tabel Metadata Aplikasi (menandai inisialisasi awal agar data yang dihapus tidak muncul lagi)
        CREATE TABLE IF NOT EXISTS app_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        """
    )

    _migrate_tenants_to_age_group(conn)
    conn.execute("BEGIN IMMEDIATE")
    _seed_initial_users(conn)
    _seed_sample_kos_data(conn)
    sync_all_room_statuses(conn)
    conn.commit()
    conn.close()


def _migrate_tenants_to_age_group(conn):
    """Migrasi aman tabel tenants lama (phone/nik/kontak) ke kolom age_group jika ada."""
    cols = [row["name"] for row in conn.execute("PRAGMA table_info(tenants)").fetchall()]
    if "age_group" in cols and "phone" not in cols:
        return

    conn.execute("PRAGMA foreign_keys = OFF")
    conn.executescript(
        """
        CREATE TABLE tenants_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            age_group TEXT NOT NULL,
            room_id INTEGER,
            move_in_date TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('Aktif', 'Keluar')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
            FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE SET NULL
        );
        INSERT INTO tenants_new (id, full_name, age_group, room_id, move_in_date, status, updated_at)
        SELECT id, full_name, 'Dewasa (26–59 tahun)', room_id, move_in_date, status, updated_at
        FROM tenants;
        DROP TABLE tenants;
        ALTER TABLE tenants_new RENAME TO tenants;
        """
    )
    conn.execute("PRAGMA foreign_keys = ON")


def sync_room_status(conn, room_id, maintenance=None):
    """
    Menjaga status kamar selalu otomatis sesuai keberadaan penghuni aktif:
    - Jika ada penghuni status 'Aktif' -> otomatis 'Terisi'
    - Jika tidak ada penghuni aktif -> 'Perbaikan' (bila maintenance=True atau status saat ini Perbaikan dan maintenance is None), selain itu 'Tersedia'.
    """
    if not room_id:
        return "Tersedia"

    active_count = conn.execute(
        "SELECT COUNT(*) FROM tenants WHERE room_id = ? AND status = 'Aktif'",
        (room_id,),
    ).fetchone()[0]

    if active_count > 0:
        new_status = "Terisi"
    else:
        if maintenance is True:
            new_status = "Perbaikan"
        elif maintenance is False:
            new_status = "Tersedia"
        else:
            row = conn.execute("SELECT status FROM rooms WHERE id = ?", (room_id,)).fetchone()
            new_status = "Perbaikan" if (row and row["status"] == "Perbaikan") else "Tersedia"

    conn.execute(
        "UPDATE rooms SET status = ?, updated_at = datetime('now', 'localtime') WHERE id = ?",
        (new_status, room_id),
    )
    return new_status


def sync_all_room_statuses(conn):
    """Menyelaraskan status seluruh kamar berdasarkan data penghuni aktif."""
    rooms = conn.execute("SELECT id FROM rooms").fetchall()
    for r in rooms:
        sync_room_status(conn, r["id"])


def _seed_initial_users(conn):
    """
    Membuat akun ADMIN dan USER awal dari Environment Variables.
    Tidak ada password yang ditulis langsung (hard-code) di source code.
    """
    existing_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if existing_users > 0:
        return

    if Config.ADMIN_USERNAME and Config.ADMIN_PASSWORD:
        conn.execute(
            "INSERT OR IGNORE INTO users (username, full_name, password_hash, role) VALUES (?, ?, ?, ?)",
            (
                Config.ADMIN_USERNAME.strip(),
                "Pengelola Kos (Admin)",
                generate_password_hash(Config.ADMIN_PASSWORD),
                "ADMIN",
            ),
        )

    if Config.USER_USERNAME and Config.USER_PASSWORD:
        conn.execute(
            "INSERT OR IGNORE INTO users (username, full_name, password_hash, role) VALUES (?, ?, ?, ?)",
            (
                Config.USER_USERNAME.strip(),
                "Penghuni / Staf (Read-Only)",
                generate_password_hash(Config.USER_PASSWORD),
                "USER",
            ),
        )


def _seed_sample_kos_data(conn):
    """Mengisi contoh data hanya sekali saat database benar-benar baru dibuat."""
    already_seeded = conn.execute(
        "SELECT 1 FROM app_meta WHERE key = 'sample_seeded'"
    ).fetchone()
    if already_seeded:
        return

    existing_rooms = conn.execute("SELECT COUNT(*) FROM rooms").fetchone()[0]
    existing_logs = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
    if existing_rooms > 0 or existing_logs > 0:
        conn.execute(
            "INSERT OR IGNORE INTO app_meta (key, value) VALUES ('sample_seeded', '1')"
        )
        return

    room_specs = [
        ("A-01", "VIP", 1, "Terisi", "Menghadap taman depan"),
        ("A-02", "Deluxe", 1, "Terisi", "Dekat dapur bersama"),
        ("A-03", "Standar", 1, "Tersedia", "Siap huni bulan ini"),
        ("B-01", "VIP", 2, "Terisi", "Lantai 2 tenang"),
        ("B-02", "Deluxe", 2, "Tersedia", "Baru dicat ulang"),
        ("B-03", "Standar", 2, "Perbaikan", "Perbaikan kran air"),
    ]
    sample_rooms = []
    for number, rtype, flr, st, note in room_specs:
        pkg = calculate_room_package(rtype, flr)
        sample_rooms.append((number, pkg["room_type"], pkg["floor"], pkg["monthly_price"], pkg["facilities"], st, note))
    conn.executemany(
        """
        INSERT INTO rooms (room_number, room_type, floor, monthly_price, facilities, status, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        sample_rooms,
    )

    rooms_map = {
        row["room_number"]: (row["id"], row["monthly_price"])
        for row in conn.execute("SELECT id, room_number, monthly_price FROM rooms").fetchall()
    }

    sample_tenants = [
        ("Nadia Putri Lestari", "Dewasa Muda (18–25 tahun)", rooms_map["A-01"][0], "2026-07-01", "Aktif"),
        ("Raka Pratama Wijaya", "Dewasa (26–59 tahun)", rooms_map["A-02"][0], "2026-09-15", "Aktif"),
        ("Salsa Azzahra", "Remaja (13–17 tahun)", rooms_map["B-01"][0], "2026-10-01", "Aktif"),
    ]
    conn.executemany(
        """
        INSERT INTO tenants (full_name, age_group, room_id, move_in_date, status)
        VALUES (?, ?, ?, ?, ?)
        """,
        sample_tenants,
    )

    tenants_map = {
        row["full_name"]: (row["id"], row["room_id"], r_price)
        for row in conn.execute("SELECT id, full_name, room_id FROM tenants").fetchall()
        for r_price in [
            conn.execute("SELECT monthly_price FROM rooms WHERE id = ?", (row["room_id"],)).fetchone()[0]
        ]
    }

    sample_payments = [
        (tenants_map["Nadia Putri Lestari"][0], tenants_map["Nadia Putri Lestari"][1], "2026-12", tenants_map["Nadia Putri Lestari"][2], "2026-12-02", "Transfer", "Lunas", "Transfer BCA tepat waktu", "system"),
        (tenants_map["Raka Pratama Wijaya"][0], tenants_map["Raka Pratama Wijaya"][1], "2026-12", tenants_map["Raka Pratama Wijaya"][2], "2026-12-05", "QRIS", "Lunas", "Pembayaran via QRIS", "system"),
        (tenants_map["Salsa Azzahra"][0], tenants_map["Salsa Azzahra"][1], "2026-12", tenants_map["Salsa Azzahra"][2], "2026-12-10", "Transfer", "Belum Lunas", "Menunggu konfirmasi bukti bayar", "system"),
        (tenants_map["Nadia Putri Lestari"][0], tenants_map["Nadia Putri Lestari"][1], "2026-11", tenants_map["Nadia Putri Lestari"][2], "2026-11-03", "Transfer", "Lunas", "Tagihan November", "system"),
    ]
    conn.executemany(
        """
        INSERT INTO payments (tenant_id, room_id, billing_month, amount, payment_date, method, status, notes, recorded_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        sample_payments,
    )
    conn.execute(
        "INSERT OR IGNORE INTO app_meta (key, value) VALUES ('sample_seeded', '1')"
    )

