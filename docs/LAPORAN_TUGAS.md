# LAPORAN TUGAS PERSONAL: SECURE CONTAINERIZED APPLICATION
## Tema 8: Sistem Manajemen Kos (`PeachKos`)
*Build → Containerize → Test → Secure → Document*

---

## BAB 1 — PENDAHULUAN

### 1.1 Latar Belakang
Pengelolaan kos secara manual sering menimbulkan kesalahan pencatatan ketersediaan kamar, data penghuni, dan status pembayaran bulanan. Oleh karena itu, dibangun aplikasi web **PeachKos** berbasis Python (Flask) dan SQLite. Agar aplikasi konsisten di berbagai lingkungan serta terlindungi dari risiko keamanan dasar, aplikasi dikemas ke dalam **Docker Container** dan diterapkan praktik *Security Assessment*, *Security Hardening*, *RBAC*, *Secret Management*, serta prinsip *Zero Trust*.

### 1.2 Tujuan
1. Membangun aplikasi web manajemen kos (Dashboard, CRUD Kamar, Penghuni, Pembayaran).
2. Mengemas aplikasi ke dalam Docker Container menggunakan `Dockerfile` dan `.dockerignore`.
3. Mengidentifikasi potensi risiko keamanan (*Security Assessment*).
4. Menerapkan *Security Hardening*: Authentication, Authorization/RBAC, Least Privilege, Secret Management, dan Container Security.
5. Menyusun *Security Audit Matrix*, melakukan 5 pengujian keamanan, serta menganalisis penerapan *Zero Trust*.

### 1.3 Deskripsi Aplikasi
**PeachKos** adalah aplikasi web manajemen kos dengan antarmuka bertema warna peach yang memiliki dua tingkat akses:
- **ADMIN**: mengelola penuh data kamar, penghuni, pembayaran (Tambah, Lihat, Edit, Hapus), mengelola akun pengguna, serta memantau Security Center & Audit Log.
- **USER**: melihat dashboard, daftar kamar, penghuni (dengan NIK tersamar), dan riwayat pembayaran secara *read-only*.

---

## BAB 2 — PERANCANGAN APLIKASI

### 2.1 Arsitektur Aplikasi
```text
Browser (Client)
    │ HTTP (Port 5000) + Security Headers + CSRF Token
    ▼
Docker Container (Non-root user: appuser, Python 3.13-slim + Gunicorn)
    │
    ├── app.py        (Routing & Controller Flask)
    ├── security.py   (Auth, RBAC, Least Privilege, Audit Logging)
    ├── config.py     (Pembacaan Environment Variables)
    └── database.py   (Akses SQLite dengan Parameterized Query)
            │
            ▼
      /app/data/kos.db (SQLite Database pada Volume Persisten)
```

### 2.2 Fitur Utama (CRUD)
1. **Dashboard**: Total kamar, persentase okupansi, kamar tersedia, jumlah penghuni aktif, total pembayaran lunas, dan ringkasan terbaru.
2. **Manajemen Kamar**: Tambah, Lihat/Filter, Edit, dan Hapus kamar (`room_number`, `room_type`, `floor`, `notes`) dengan perhitungan otomatis **harga sewa**, **fasilitas** (`Standar`/`Deluxe`/`VIP` + tambahan per lantai), serta **status** otomatis (`Tersedia`/`Terisi`/`Perbaikan`).
3. **Manajemen Penghuni**: Tambah, Lihat/Filter, Edit, dan Hapus penghuni (`full_name`, `age_group` kisaran umur Remaja/Dewasa Muda/Dewasa/Lansia, `room_id`, `move_in_date`, `status`) dengan penguncian kamar yang sudah dihuni penghuni lain dan sinkronisasi otomatis status kamar.
4. **Manajemen Pembayaran**: Tambah, Lihat/Filter bulan/metode/status, Edit, dan Hapus transaksi (`tenant_id`, `billing_month`, `amount` otomatis sesuai tarif kamar, `payment_date`, `method` visual berbeda untuk `Transfer`/`QRIS`/`Tunai`, `status`).

### 2.3 Rancangan Database SQLite
- `users`: `id`, `username`, `full_name`, `password_hash`, `role` (`ADMIN`/`USER`), `is_active`, `created_at`
- `rooms`: `id`, `room_number`, `room_type`, `floor`, `monthly_price`, `facilities`, `status`, `notes`, `updated_at`
- `tenants`: `id`, `full_name`, `age_group`, `room_id`, `move_in_date`, `status`, `updated_at`
- `payments`: `id`, `tenant_id`, `room_id`, `billing_month`, `amount`, `payment_date`, `method`, `status`, `notes`, `recorded_by`, `created_at`
- `audit_logs`: `id`, `timestamp`, `username`, `role`, `action`, `target`, `status`, `ip_address`, `details`
- `app_meta`: `key`, `value` (menjaga agar data yang sudah dihapus tidak diisi ulang saat container restart)

### 2.4 Alur Aplikasi
`User → Login (Authentication) → Cek Role (Authorization / RBAC) → Prinsip Least Privilege → Operasi Aplikasi → Database SQLite + Audit Log`

---

## BAB 3 — CONTAINERIZATION

### 3.1 Penjelasan Instruksi `Dockerfile`
- `FROM python:3.13-slim`: Menggunakan base image Python resmi yang ringkas (*minimal image*) untuk memperkecil *attack surface*.
- `WORKDIR /app`: Menetapkan direktori kerja di dalam container.
- `COPY`: Menyalin `requirements.txt` dan source code aplikasi (`.env` serta database lokal dikecualikan lewat `.dockerignore`).
- `RUN`: Membuat grup/user non-root (`appuser`), menginstal dependency via `pip`, dan mengatur kepemilikan folder `/app/data`.
- `USER appuser`: Menjalankan proses container tanpa hak akses `root`.
- `EXPOSE 5000`: Mendokumentasikan port layanan web container.
- `CMD`: Menjalankan aplikasi menggunakan server WSGI `gunicorn` pada `0.0.0.0:5000`.

### 3.2 Perintah Build & Run
```bash
# Build image
docker build -t sistem-kos .

# Jalankan container dengan environment file (tanpa hard-code secret di image)
docker run -d -p 5050:5000 --env-file .env --name peachkos-app sistem-kos

# Atau jalankan via Docker Compose (otomatis memakai volume persisten & no-new-privileges)
docker compose up -d --build

# Verifikasi image & container berjalan
docker images
docker ps
```

### 3.3 Alur Pengujian Container
`Source Code (app.py, templates/, static/) → Dockerfile → Docker Image (sistem-kos:latest) → Docker Container (peachkos-app) → Web Application (http://localhost:5050)`

---

## BAB 4 — SECURITY ASSESSMENT & SECURITY AUDIT MATRIX

### 4.1 Identifikasi Risiko (5 Temuan Utama)
| No. | Temuan | Risiko |
|---|---|---|
| 1 | Tidak ada authentication pada aplikasi awal | User tidak teridentifikasi |
| 2 | Semua user memiliki akses yang sama | *Excessive privilege* |
| 3 | Password/secret ditulis langsung di source code | *Credential leakage* |
| 4 | Container berjalan sebagai user `root` | *Privilege escalation* |
| 5 | Database & endpoint sensitif dapat diakses langsung | *Unauthorized access* |

### 4.2 Security Audit Matrix
| No. | Asset | Threat | Vulnerability | Risk | Security Control | Status |
|---|---|---|---|---|---|---|
| 1 | User Account | Credential theft / Brute-force | Password lemah atau tersimpan plaintext | High | Password hashing (scrypt/PBKDF2), password policy, cookie HttpOnly | Fixed |
| 2 | Database SQLite | Unauthorized access & SQL Injection | Tidak ada authorization & query tidak aman | High | RBAC (`ADMIN`/`USER`), Least Privilege, Parameterized SQL | Fixed |
| 3 | Source Code | Secret leakage | Password & `SECRET_KEY` hard-code | High | Environment Variables (`.env` / `--env-file`) + `.dockerignore` | Fixed |
| 4 | Docker Container | Privilege escalation | Container berjalan sebagai `root` | Medium | Non-root user (`appuser`), image `python:3.13-slim`, `no-new-privileges` | Fixed |
| 5 | Web Routes & API/Form | Unauthorized operation & CSRF | Access control lemah pada CRUD & `/admin` | High | `@role_required('ADMIN')`, CSRF token, Audit Logging | Fixed |

---

## BAB 5 — SECURITY HARDENING

1. **Authentication**: Halaman `/login` memverifikasi username & hash password menggunakan `werkzeug.security` (`check_password_hash`), meregenerasi session saat login, dan mengaktifkan `HttpOnly` serta `SameSite=Lax` pada cookie.
2. **Authorization / RBAC**:
   - `ADMIN`: Create, Read, Update, Delete (Kamar, Penghuni, Pembayaran) + `/admin`, `/admin/users`, `/admin/logs`.
   - `USER`: Read-Only (`Dashboard`, `Data Kamar`, `Data Penghuni`, `Pembayaran`). Percobaan ke `/admin` atau route CRUD menghasilkan `403 ACCESS DENIED`.
3. **Least Privilege**: Role `USER` hanya memperoleh hak baca (*view-only*) tanpa tombol maupun izin akses endpoint Create/Update/Delete serta tidak dapat melihat daftar akun atau `audit_logs` di `/admin`. Selain itu, data penghuni menerapkan minimasi data (menggunakan kisaran umur tanpa menyimpan NIK atau kontak sensitif).
4. **Secret Management**: `FLASK_SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `USER_USERNAME`, dan `USER_PASSWORD` dibaca dari `os.environ` (`config.py`), tidak pernah ditulis hard-code di source code ataupun disalin ke dalam Docker image.
5. **Container Security**:
   - Menggunakan image minimal `python:3.13-slim`.
   - Menjalankan proses sebagai non-root user `appuser`.
   - Menggunakan `.dockerignore` untuk memblokir `.env`, `*.db`, `tests/`, dan `docs/`.
   - Menambahkan `HEALTHCHECK` dan opsi `no-new-privileges:true` di `docker-compose.yml`.

---

## BAB 6 — PENGUJIAN KEAMANAN & ANALISIS ZERO TRUST

### 6.1 Skenario 5 Pengujian Wajib
1. **Test 1 — Login Berhasil**: Username & password benar → diarahkan ke Dashboard (`200 OK`) dan dicatat di `audit_logs` sebagai `SUCCESS`.
2. **Test 2 — Password Salah**: Username benar + password salah → login ditolak (`401 Unauthorized`) dengan pesan error dan dicatat sebagai `FAILED`.
3. **Test 3 — User Mengakses Halaman Admin**: Login sebagai `USER`, akses `/admin` atau `/rooms/add` → ditolak (`403 ACCESS DENIED`) dan dicatat sebagai `DENIED`.
4. **Test 4 — Secret Management**: Pemeriksaan statis pada `config.py`, `database.py`, `security.py`, `app.py`, dan `Dockerfile` membuktikan tidak ada password atau `SECRET_KEY` statis di source code.
5. **Test 5 — Container Non-Root**: Pemeriksaan `Dockerfile` (`USER appuser`, `python:3.13-slim`), `.dockerignore`, serta halaman `/admin` dan perintah `docker exec peachkos-app whoami` menunjukkan aplikasi berjalan bukan sebagai `root` (`appuser`).

### 6.2 Zero Trust Mini Analysis
Prinsip *Zero Trust* (*"Never trust, always verify"*) diterapkan pada alur:
`User → Authentication → Authorization → Least Privilege → Application → Database`
- **Authentication**: Setiap sesi diverifikasi melalui session cookie bertanda tangan `FLASK_SECRET_KEY` dan hash password yang kuat.
- **Authorization**: Tidak ada akses implisit; setiap endpoint memvalidasi role (`ADMIN` vs `USER`) di sisi server.
- **Least Privilege**: Pengguna biasa hanya mendapatkan hak baca (*read-only*) tanpa akses ke endpoint modifikasi data maupun informasi sensitif di panel `/admin`.
- **Verification**: Setiap request diverifikasi ulang (`load_logged_in_user` memeriksa status `is_active` user di DB), setiap form `POST` divalidasi CSRF token-nya, dan seluruh query SQL menggunakan parameterized binding.
- **Monitoring / Logging**: Seluruh login berhasil/gagal, perubahan data CRUD, dan penolakan akses (`403`) dicatat ke tabel `audit_logs` yang dapat dipantau di `/admin/logs`.

---

## BAB 7 — KESIMPULAN

- **Hasil**: Aplikasi **PeachKos** telah berhasil dibangun lengkap dengan fitur Dashboard, CRUD Kamar, CRUD Penghuni, CRUD Pembayaran, dikemas dalam Docker (`Dockerfile` non-root + `.dockerignore`), serta diamankan dengan Authentication, RBAC, Least Privilege, Secret Management, CSRF Protection, dan Audit Logging.
- **Keterbatasan**: Penyimpanan masih menggunakan SQLite lokal dan belum menerapkan *Multi-Factor Authentication (MFA)* atau HTTPS termination (reverse proxy Nginx/Caddy).
- **Pengembangan Selanjutnya**: Migrasi database ke PostgreSQL, penambahan upload bukti bayar tervalidasi, pengingat tagihan otomatis via WhatsApp/email, dan pemindaian image otomatis (`trivy`/`docker scout`) di pipeline CI/CD.

---

## LAMPIRAN A — JAWABAN 10 PERTANYAAN ANALISIS (BAGIAN O)

1. **Apa perbedaan antara authentication dan authorization pada aplikasi Anda?**
   *Authentication* memverifikasi identitas pengguna ("siapa Anda?") melalui username dan pencocokan hash password pada halaman `/login`. *Authorization* menentukan hak akses pengguna tersebut setelah teridentifikasi ("apa yang boleh Anda lakukan?") melalui pemeriksaan role `ADMIN` atau `USER` pada decorator `@role_required`.
2. **Mengapa aplikasi Anda membutuhkan RBAC?**
   RBAC (*Role-Based Access Control*) memisahkan tanggung jawab antara pengelola kos (`ADMIN`) yang berhak mengubah data kamar/penghuni/pembayaran dengan pengguna biasa (`USER`) yang hanya perlu melihat informasi kos, sehingga mencegah perubahan data secara tidak sengaja maupun penyalahgunaan wewenang.
3. **Apa risiko jika seluruh user diberikan hak akses administrator?**
   Terjadi *excessive privilege*: setiap akun dapat menghapus data penghuni, memanipulasi catatan pembayaran lunas/belum lunas, menonaktifkan akun pengelola asli, serta mengakses log keamanan sistem.
4. **Apa risiko jika password database ditulis langsung dalam source code?**
   Terjadi *credential leakage*: siapa pun yang membaca repository GitHub, file backup, atau layer Docker image dapat langsung mengambil password atau `SECRET_KEY`, lalu memalsukan session atau mengambil alih akun admin.
5. **Apa risiko menjalankan container menggunakan user root?**
   Jika terdapat celah pada aplikasi web (misalnya *Remote Code Execution*), penyerang langsung mendapatkan hak `root` di dalam container dan berpotensi melakukan *privilege escalation* atau *container breakout* ke host.
6. **Apa saja asset paling penting pada aplikasi Anda?**
   Data akun pengguna (`users` beserta `password_hash`), database kamar/penghuni & transaksi pembayaran (`rooms`, `tenants`, `payments`), `FLASK_SECRET_KEY`, serta source code dan container runtime.
7. **Sebutkan minimal tiga threat yang mungkin menyerang aplikasi Anda.**
   (1) *Credential theft / brute-force* pada halaman login, (2) *Unauthorized access / privilege escalation* oleh user biasa ke endpoint `/admin` atau CRUD, (3) *Secret leakage* dari source code/image Docker, serta (4) *SQL Injection* dan *CSRF*.
8. **Sebutkan minimal tiga vulnerability yang ditemukan.**
   (1) Tidak adanya mekanisme login sebelum hardening, (2) Tidak adanya pemisahan role & access control pada endpoint sensitif, (3) Risiko hard-code credential & secret key, dan (4) Konfigurasi default Docker yang berjalan sebagai `root`.
9. **Bagaimana security control yang Anda terapkan mengurangi risiko tersebut?**
   Hashing password (`scrypt/PBKDF2`) + session `HttpOnly` melindungi kredensial; RBAC `@role_required` & minimasi data membatasi akses berdasarkan *Least Privilege*; Environment Variables + `.dockerignore` mencegah secret bocor ke kode/image; parameterized SQL + CSRF token mencegah injeksi dan pemalsuan request; serta `USER appuser` di `Dockerfile` meminimalkan dampak eksploitasi container.
10. **Bagaimana prinsip Zero Trust dapat diterapkan pada aplikasi Anda?**
    Dengan tidak memercayai request secara otomatis: setiap request selalu memverifikasi status aktif user di database, memvalidasi role RBAC di server, memvalidasi token CSRF pada setiap `POST`, membatasi tampilan data sensitif (Least Privilege), dan mencatat setiap akses berhasil maupun ditolak ke dalam `audit_logs`.

---

## LAMPIRAN B — CHECKLIST 14 SCREENSHOT WAJIB (BAGIAN L)

1. Source code aplikasi (`app.py`, `security.py`, `database.py` di VS Code).
2. Isi `Dockerfile` dan `.dockerignore`.
3. Output terminal proses `docker build -t sistem-kos .`.
4. Output terminal `docker images`.
5. Output terminal `docker ps`.
6. Tampilan Dashboard PeachKos berjalan di browser (`http://localhost:5050`).
7. Tampilan halaman Login (`/login`).
8. Bukti Login berhasil (flash message selamat datang + masuk Dashboard).
9. Bukti Login gagal (password salah -> pesan ditolak).
10. Halaman Authorization / RBAC (`Kelola Akun` & perbedaan menu `ADMIN` vs `USER`).
11. Tampilan **403 ACCESS DENIED** saat akun `USER` mengakses `/admin`.
12. Konfigurasi security container (`docker exec peachkos-app whoami` -> `appuser` & kartu status di `/admin`).
13. Tabel **Security Audit Matrix** pada halaman `/admin`.
14. Hasil **Security Testing** (`pytest -v` dan halaman `/admin/logs`).

