"""
Konfigurasi Aplikasi PeachKos (Sistem Manajemen Kos).
Semua credential & secret diambil dari Environment Variables (bukan hard-code).
Anda dapat mengubah nama aplikasi atau pengaturan non-rahasia di sini dengan mudah.
"""

import os
import secrets
from dotenv import load_dotenv

# Muat file .env jika berjalan secara lokal (file .env TIDAK ikut ke Docker image)
load_dotenv()


class Config:
    # Branding aplikasi (bebas diubah sesuai nama kos Anda)
    APP_NAME = os.environ.get("APP_NAME", "PeachKos")
    APP_TAGLINE = os.environ.get("APP_TAGLINE", "Sistem Manajemen Kos Aman & Terintegrasi")

    # Secret Key untuk session & CSRF (wajib via env var; fallback acak per-proses agar tidak statis)
    SECRET_KEY = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
    SECRET_FROM_ENV = bool(os.environ.get("FLASK_SECRET_KEY"))

    # Lokasi file database SQLite (di dalam container diarahkan ke /app/data/kos.db)
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH",
        os.path.join(BASE_DIR, "data", "kos.db"),
    )

    # Pengaturan Keamanan Session Cookie
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
    PERMANENT_SESSION_LIFETIME_MINUTES = int(os.environ.get("SESSION_TIMEOUT_MINUTES", "60"))

    # Akun awal (dibaca dari environment variable, tidak pernah di-hardcode di kode sumber)
    ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME")
    ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
    USER_USERNAME = os.environ.get("USER_USERNAME")
    USER_PASSWORD = os.environ.get("USER_PASSWORD")

    # Pilihan Kisaran Umur Penghuni (Mudah Diubah)
    AGE_GROUPS = [
        "Remaja (13–17 tahun)",
        "Dewasa Muda (18–25 tahun)",
        "Dewasa (26–59 tahun)",
        "Lansia (60+ tahun)",
    ]

    # =========================================================================
    # Paket Tipe Kamar, Fasilitas & Harga Sewa Otomatis (Mudah Diubah)
    # Rumus Harga: base_price + ((lantai - 1) * FLOOR_SURCHARGE)
    # =========================================================================
    FLOOR_SURCHARGE = 100000  # Tambahan Rp 100.000 per kenaikan lantai (Lt.1 = +0, Lt.2 = +100rb, dst.)
    ROOM_PACKAGES = {
        "Standar": {
            "base_price": 1000000,
            "facilities": "Kipas Angin, Kasur Single, Lemari, Wi-Fi, Kamar Mandi Luar",
        },
        "Deluxe": {
            "base_price": 1450000,
            "facilities": "AC, Kasur Queen, Lemari, Meja Belajar, Wi-Fi, Kamar Mandi Dalam",
        },
        "VIP": {
            "base_price": 1900000,
            "facilities": "AC, Water Heater, Smart TV, Kasur Queen, Lemari, Meja Belajar, Wi-Fi, Kamar Mandi Dalam, Balkon",
        },
    }


def calculate_room_package(room_type, floor):
    """Menghitung harga sewa bulanan dan fasilitas otomatis berdasarkan tipe kamar dan lantai."""
    package = Config.ROOM_PACKAGES.get(room_type) or Config.ROOM_PACKAGES["Standar"]
    try:
        floor_int = max(1, int(floor))
    except (ValueError, TypeError):
        floor_int = 1

    monthly_price = package["base_price"] + ((floor_int - 1) * Config.FLOOR_SURCHARGE)
    return {
        "room_type": room_type if room_type in Config.ROOM_PACKAGES else "Standar",
        "floor": floor_int,
        "monthly_price": monthly_price,
        "facilities": package["facilities"],
        "base_price": package["base_price"],
        "floor_surcharge": (floor_int - 1) * Config.FLOOR_SURCHARGE,
    }


