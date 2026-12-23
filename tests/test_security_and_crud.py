"""
Pengujian Keamanan & Fungsionalitas (CRUD) PeachKos.
Mencakup 5 pengujian wajib pada Pedoman Tugas Bagian I + CRUD Kamar/Penghuni/Pembayaran:
- Test 1: Login berhasil dengan username & password benar
- Test 2: Login ditolak dengan password salah
- Test 3: User biasa (role USER) mengakses /admin & aksi ADMIN -> 403 ACCESS DENIED
- Test 4: Secret management (tidak ada password/secret key hard-code di source code)
- Test 5: Konfigurasi container non-root pada Dockerfile & .dockerignore
"""

import os
import re
import sys
from pathlib import Path
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """Menyiapkan instance aplikasi dengan database terisolasi untuk pengujian."""
    db_file = tmp_path / "test_kos.db"
    monkeypatch.setenv("FLASK_SECRET_KEY", "test-secret-key-tidak-untuk-produksi-123456")
    monkeypatch.setenv("ADMIN_USERNAME", "admin_test")
    monkeypatch.setenv("ADMIN_PASSWORD", "AdminTest123")
    monkeypatch.setenv("USER_USERNAME", "user_test")
    monkeypatch.setenv("USER_PASSWORD", "UserTest123")
    monkeypatch.setenv("DATABASE_PATH", str(db_file))

    # Reload config agar membaca env var baru untuk pengujian
    import importlib
    import config
    import database
    import security
    import app as app_module

    importlib.reload(config)
    importlib.reload(database)
    importlib.reload(security)
    importlib.reload(app_module)

    flask_app = app_module.create_app({"TESTING": True, "DATABASE_PATH": str(db_file)})
    with flask_app.test_client() as test_client:
        yield test_client


def _extract_csrf(html_bytes):
    match = re.search(rb'name="csrf_token" value="([^"]+)"', html_bytes)
    assert match, "CSRF token tidak ditemukan di form HTML"
    return match.group(1).decode("utf-8")


def _login(client, username, password):
    page = client.get("/login")
    token = _extract_csrf(page.data)
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": token},
        follow_redirects=True,
    )


def test_1_login_success(client):
    """Test 1 — Username benar + password benar -> login berhasil."""
    resp = _login(client, "admin_test", "AdminTest123")
    assert resp.status_code == 200
    assert b"Dashboard" in resp.data
    assert b"Selamat datang kembali" in resp.data


def test_2_login_wrong_password(client):
    """Test 2 — Username benar + password salah -> login ditolak (401)."""
    page = client.get("/login")
    token = _extract_csrf(page.data)
    resp = client.post(
        "/login",
        data={"username": "admin_test", "password": "PasswordSalah999", "csrf_token": token},
        follow_redirects=False,
    )
    assert resp.status_code == 401
    assert b"Username atau password salah" in resp.data


def test_3_user_access_admin_denied(client):
    """Test 3 — Role USER mengakses /admin dan endpoint CRUD -> 403 ACCESS DENIED."""
    login_resp = _login(client, "user_test", "UserTest123")
    assert login_resp.status_code == 200

    # User boleh melihat dashboard & data (Least Privilege: Read-Only)
    assert client.get("/rooms").status_code == 200
    assert client.get("/tenants").status_code == 200
    assert client.get("/payments").status_code == 200

    # User tidak boleh mengakses /admin -> 403 ACCESS DENIED
    admin_resp = client.get("/admin")
    assert admin_resp.status_code == 403
    assert b"ACCESS DENIED" in admin_resp.data

    # User tidak boleh melakukan operasi tambah kamar -> 403 ACCESS DENIED
    add_room_resp = client.get("/rooms/add")
    assert add_room_resp.status_code == 403


def test_4_no_hardcoded_secrets_in_source():
    """Test 4 — Buktikan tidak ada credential/password hard-code di source code aplikasi."""
    source_files = ["config.py", "database.py", "security.py", "app.py", "Dockerfile"]
    forbidden_patterns = [
        r'password\s*=\s*["\'][^"\']+["\']',
        r'ADMIN_PASSWORD\s*=\s*["\'][^"\']+["\']',
        r'SECRET_KEY\s*=\s*["\'][A-Za-z0-9_\-]{8,}["\']',
    ]
    for filename in source_files:
        content = (PROJECT_ROOT / filename).read_text(encoding="utf-8")
        for pattern in forbidden_patterns:
            assert not re.search(pattern, content), (
                f"Terdeteksi indikasi secret hard-code di {filename}: {pattern}"
            )


def test_5_container_security_config():
    """Test 5 — Verifikasi konfigurasi non-root user, slim image, dan .dockerignore."""
    dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
    dockerignore = (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8")

    assert "slim" in dockerfile, "Dockerfile harus menggunakan base image minimal (slim)"
    assert "USER appuser" in dockerfile, "Dockerfile harus menjalankan container sebagai non-root user"
    assert "EXPOSE 5000" in dockerfile
    assert ".env" in dockerignore, ".dockerignore harus memblokir file .env"
    assert "*.db" in dockerignore, ".dockerignore harus memblokir file database lokal"


def test_crud_rooms_tenants_payments_as_admin(client):
    """Verifikasi CRUD serta aturan harga otomatis, kamar eksklusif, & status otomatis."""
    _login(client, "admin_test", "AdminTest123")

    # 1. Tambah Kamar baru (Deluxe Lantai 3 -> otomatis Rp 1.650.000, status Tersedia, tanpa input fasilitas)
    page = client.get("/rooms/add")
    assert b'name="facilities"' not in page.data, "Form input fasilitas manual harus dihapus"
    token = _extract_csrf(page.data)
    resp = client.post(
        "/rooms/add",
        data={
            "csrf_token": token,
            "room_number": "C-09",
            "room_type": "Deluxe",
            "floor": "3",
            "notes": "Kamar uji coba",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"C-09" in resp.data
    assert b"Rp 1.650.000" in resp.data

    # 2. Edit Kamar C-09 -> ubah ke VIP Lantai 2 (otomatis Rp 2.000.000 + Smart TV)
    rooms_page = client.get("/rooms?q=C-09")
    edit_match = re.search(rb'/rooms/(\d+)/edit', rooms_page.data)
    assert edit_match
    room_id = edit_match.group(1).decode("utf-8")

    edit_form = client.get(f"/rooms/{room_id}/edit")
    token = _extract_csrf(edit_form.data)
    resp_edit = client.post(
        f"/rooms/{room_id}/edit",
        data={
            "csrf_token": token,
            "room_number": "C-09",
            "room_type": "VIP",
            "floor": "2",
            "notes": "Diubah ke VIP",
        },
        follow_redirects=True,
    )
    assert resp_edit.status_code == 200
    assert b"VIP" in resp_edit.data
    assert b"Rp 2.000.000" in resp_edit.data
    assert b"Smart TV" in resp_edit.data

    # 3. Tambah Penghuni pada kamar C-09 -> kamar otomatis menjadi Terisi
    t_form = client.get("/tenants/add")
    assert b'name="age_group"' in t_form.data
    assert b'name="phone"' not in t_form.data
    assert b'name="id_number"' not in t_form.data
    assert b'name="emergency_contact"' not in t_form.data
    token = _extract_csrf(t_form.data)
    resp_tenant = client.post(
        "/tenants/add",
        data={
            "csrf_token": token,
            "full_name": "Bintang Ramadhan",
            "age_group": "Dewasa Muda (18\u201325 tahun)",
            "room_id": room_id,
            "move_in_date": "2026-12-01",
            "status": "Aktif",
        },
        follow_redirects=True,
    )
    assert resp_tenant.status_code == 200
    assert b"Bintang Ramadhan" in resp_tenant.data
    assert b"Dewasa Muda" in resp_tenant.data
    assert b"Terisi" in client.get("/rooms?q=C-09").data

    # 3b. Kamar C-09 tidak boleh bisa dipilih untuk penghuni kedua
    t_form_2 = client.get("/tenants/add")
    assert b"Sudah dihuni (Bintang Ramadhan)" in t_form_2.data
    token2 = _extract_csrf(t_form_2.data)
    resp_conflict = client.post(
        "/tenants/add",
        data={
            "csrf_token": token2,
            "full_name": "Penghuni Kedua",
            "age_group": "Lansia (60+ tahun)",
            "room_id": room_id,
            "move_in_date": "2026-12-02",
            "status": "Aktif",
        },
        follow_redirects=True,
    )
    assert b"sudah dihuni oleh Bintang Ramadhan" in resp_conflict.data

    # 4. Tambah Pembayaran untuk Bintang Ramadhan -> nominal otomatis mengikuti harga C-09 (Rp 2.000.000)
    t_search = client.get("/tenants?q=Bintang")
    t_match = re.search(rb'/tenants/(\d+)/edit', t_search.data)
    assert t_match
    tenant_id = t_match.group(1).decode("utf-8")

    p_form = client.get("/payments/add")
    token = _extract_csrf(p_form.data)
    resp_pay = client.post(
        "/payments/add",
        data={
            "csrf_token": token,
            "tenant_id": tenant_id,
            "billing_month": "2026-12",
            "payment_date": "2026-12-11",
            "method": "QRIS",
            "status": "Lunas",
            "notes": "Lunas bulan pertama",
        },
        follow_redirects=True,
    )
    assert resp_pay.status_code == 200
    assert b"Bintang Ramadhan" in resp_pay.data
    assert b"Rp 2.000.000" in resp_pay.data

    # 5. Hapus penghuni -> status C-09 otomatis kembali Tersedia, lalu hapus C-09
    t_search = client.get("/tenants?q=Bintang")
    token = _extract_csrf(t_search.data)
    del_t = client.post(
        f"/tenants/{tenant_id}/delete",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert del_t.status_code == 200
    assert b"berhasil dihapus" in del_t.data
    assert b"Tersedia" in client.get("/rooms?q=C-09").data

    r_search = client.get("/rooms?q=C-09")
    token = _extract_csrf(r_search.data)
    del_r = client.post(
        f"/rooms/{room_id}/delete",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert del_r.status_code == 200
    assert b"berhasil dihapus" in del_r.data


def test_deleted_data_never_reseeds_after_restart(client):
    """Verifikasi data yang dihapus tetap hilang setelah init_db() dipanggil ulang (restart)."""
    import database

    _login(client, "admin_test", "AdminTest123")
    # Hapus seluruh kamar via UI
    rooms_page = client.get("/rooms")
    for rid in re.findall(rb'/rooms/(\d+)/delete', rooms_page.data):
        page = client.get("/rooms")
        token = _extract_csrf(page.data)
        client.post(f"/rooms/{rid.decode()}/delete", data={"csrf_token": token})

    assert b"A-01" not in client.get("/rooms").data

    # Simulasikan restart aplikasi / container
    database.init_db()
    assert b"A-01" not in client.get("/rooms").data

