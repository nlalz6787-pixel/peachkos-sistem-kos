# PeachKos — Sistem Manajemen Kos Aman (Secure Containerized Application)

Aplikasi web manajemen kos bertema warna **Peach** menggunakan **Python + Flask + SQLite** yang dikemas ke dalam **Docker Container** dengan penerapan *Security Assessment*, *Security Hardening* (Authentication, RBAC, Least Privilege, Secret Management, Non-Root Container), *Security Audit Matrix*, dan *Zero Trust Mini Analysis* sesuai pedoman Tugas Personal.

---

## Fitur Utama

1. **Dashboard Real-time** — Ringkasan total kamar, tingkat okupansi, kamar tersedia/perbaikan, penghuni aktif, dan total pembayaran lunas beserta badge metode bayar.
2. **Manajemen Kamar (CRUD)** — Tambah, lihat, filter, edit, dan hapus kamar. Harga sewa dan fasilitas otomatis dihitung dari Tipe (`Standar`/`Deluxe`/`VIP`) & Lantai, serta status (`Tersedia`/`Terisi`/`Perbaikan`) otomatis mengikuti penghuni aktif.
3. **Manajemen Penghuni (CRUD)** — Tambah, lihat, edit, dan hapus penghuni berdasarkan **Kisaran Umur** (`Remaja`, `Dewasa Muda`, `Dewasa`, `Lansia`) dengan pilihan No. Kamar eksklusif (kamar yang sudah dihuni tidak dapat dipilih lagi).
4. **Manajemen Pembayaran (CRUD)** — Catat, edit, filter per bulan/metode/status, dan hapus riwayat pembayaran kos dengan nominal otomatis mengikuti tarif kamar serta tampilan berbeda untuk **🏦 Transfer (TF)**, **📱 QRIS**, dan **💵 Tunai**.
5. **Security & Audit Center (`/admin`)** — Khusus `ADMIN`: melihat status keamanan container runtime (`non-root`), **Security Audit Matrix**, kelola akun RBAC, serta **Audit Log** aktivitas.

---

## Struktur Proyek (Mudah Diedit)

```text
.
├── app.py                   # Route Flask utama (Dashboard, CRUD, Admin)
├── config.py                # Konfigurasi aplikasi & pembacaan Environment Variables
├── database.py              # Skema SQLite & seeding data awal
├── security.py              # Auth, RBAC, CSRF, Audit Log, Security Headers & Matrix
├── requirements.txt         # Dependency Python (minimal untuk container)
├── Dockerfile               # Image Python 3.13-slim dengan non-root user (appuser)
├── docker-compose.yml       # Menjalankan container + volume SQLite + env_file
├── .dockerignore            # Mencegah .env, database lokal, & cache masuk ke image
├── .env.example             # Contoh template Environment Variables
├── static/
│   └── css/style.css        # Tema warna Peach (variabel warna ada di bagian :root)
├── templates/               # Template HTML Jinja2 yang modular
│   ├── base.html
│   ├── login.html
│   ├── 403.html
│   ├── dashboard.html
│   ├── rooms/
│   ├── tenants/
│   ├── payments/
│   └── admin/
├── tests/
│   └── test_security_and_crud.py
└── docs/
    └── LAPORAN_TUGAS.md     # Laporan lengkap BAB 1–7 + Jawaban 10 Pertanyaan Analisis
```

### Tips Mengubah Tampilan & Kode Sendiri
- **Ganti warna peach / tema**: Edit bagian `:root` di [`static/css/style.css`](static/css/style.css).
- **Ganti nama aplikasi**: Ubah `APP_NAME` dan `APP_TAGLINE` di file `.env` atau [`config.py`](config.py).
- **Tambah kolom atau fitur**: Tambah kolom di [`database.py`](database.py), lalu sesuaikan route di [`app.py`](app.py) dan form HTML di `templates/`.

---

## Cara Menjalankan di Docker (Setelah Docker Desktop Terpasang)

### 1. Siapkan File `.env`
Pastikan file `.env` sudah ada di root proyek (salin dari `.env.example` jika belum ada) dan isi credential Anda sendiri.

### 2. Build Docker Image
```bash
docker build -t sistem-kos .
```

### 3. Jalankan Container
```bash
docker run -d -p 5050:5000 --env-file .env --name peachkos-app sistem-kos
```
*(Catatan: Port host `5050` dipakai agar tidak bentrok dengan proses sistem Windows pada port `5000`, sedangkan port di dalam container tetap `5000`.)*

Atau gunakan Docker Compose (otomatis menyimpan database di volume persisten):
```bash
docker compose up -d --build
```

### 4. Verifikasi Container Berjalan Aman (Non-Root)
```bash
docker images
docker ps
docker exec peachkos-app whoami
# Output yang diharapkan: appuser (bukan root)
```

### 5. Buka di Browser
Akses: `http://localhost:5050`

---

## Menjalankan Secara Lokal (Tanpa Docker)

```powershell
.\.venv\Scripts\python.exe app.py
```

Menjalankan Pengujian Keamanan & CRUD Otomatis (`pytest`):
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

