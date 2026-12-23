# 1. Gunakan base image Python resmi yang relatif minimal (slim)
FROM python:3.13-slim

# 2. Konfigurasi Python agar aman dan log langsung muncul di container
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_PATH=/app/data/kos.db

# 3. Buat user non-root (prinsip Least Privilege pada container)
RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser

# 4. Tetapkan direktori kerja di dalam container
WORKDIR /app

# 5. Salin dan install dependency Python terlebih dahulu (optimasi cache & minimalkan layer)
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# 6. Salin source code aplikasi (file .env & data lokal diblokir oleh .dockerignore)
COPY config.py database.py security.py app.py ./
COPY templates/ ./templates/
COPY static/ ./static/

# 7. Siapkan folder data untuk SQLite dan berikan kepemilikan ke non-root user
RUN mkdir -p /app/data && chown -R appuser:appgroup /app

# 8. Jalankan container sebagai non-root user
USER appuser

# 9. Ekspos port aplikasi Flask
EXPOSE 5000

# 10. Healthcheck container
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health')" || exit 1

# 11. Jalankan aplikasi menggunakan Gunicorn WSGI server (--preload agar init_db berjalan sekali sebelum fork)
CMD ["gunicorn", "--preload", "--bind", "0.0.0.0:5000", "--workers", "2", "--threads", "4", "app:app"]

