# Laporan Praktikum Modul 6 (Pertemuan 12) - Lab 7 DevSecOps Security Scanning Gates

## 1. Identitas Praktikan & Repositori Audit

- **Nama Lengkap & NIM Praktikan:** [I Made Obi Pranata] / [42430003]
- **Tautan Repositori GitHub DevSecOps:** https://github.com/obipranata2006/campus-event-gateway
- **Daftar Instrumen Security Gate:** Gitleaks v8 (Gate 1), Trivy FS + Semgrep SAST (Gate 2), Trivy Image (Gate 3)
- **Aplikasi target:** Campus Event & Seminar Registration Gateway (Python 3.12, FastAPI)

---

## 2. Analisis Konseptual DevSecOps & Troubleshooting

### 2.1 Konsep Shift-Left Security

Shift-Left memindahkan verifikasi keamanan ke tahap paling awal (commit dan Pull Request), bukan saat aplikasi sudah berjalan di produksi. Keuntungannya, berdasarkan hasil praktikum ini:

1. **Biaya perbaikan jauh lebih rendah.** Secret yang bocor dan CVE pada base image terdeteksi dalam hitungan detik di PR, sebelum artefak masuk ke registry atau server produksi.
2. **Pelanggaran tidak pernah sampai ke `main`.** Pada Skenario A dan B, gate memblokir PR dengan exit code 1 sehingga kode bermasalah tidak bisa digabung.
3. **Secret yang sudah masuk riwayat Git sulit ditarik kembali.** Jika baru ketahuan di produksi, kredensial harus dirotasi dan riwayat dibersihkan. Di tahap PR, cukup membuang commit sebelum merge.
4. **Bukti audit otomatis.** Setiap run menghasilkan laporan JSON/SARIF yang dapat diarsipkan.

### 2.2 Analisis Klasifikasi CVSS (HIGH vs CRITICAL)

**Temuan awal pada image yang dianggap bersih (`python:3.12-slim`, `fastapi==0.115.0`, scan lokal Trivy):**

| Lapisan | Temuan | Penjelasan |
|---|---|---|
| Paket OS Debian 13.8 | 9 HIGH (glibc, openssl, libzstd) | Semua berstatus `fixed`, perbaikan tersedia di repositori Debian |
| Python (starlette 0.38.6) | 3 HIGH | Dependensi transitif bawaan FastAPI, tidak tercantum eksplisit di `requirements.txt` |

Total 12 temuan HIGH dan 0 CRITICAL. Mitigasi yang dilakukan:

- Menambahkan `starlette>=1.3.1` pada `requirements.txt` (starlette terpasang menjadi 1.10.0).
- Menambahkan `apt-get update && apt-get upgrade -y` pada Dockerfile.
- Hasil scan ulang: **0 vulnerability** pada semua target.

**Skenario B: base image `python:3.8.5-buster`** (Debian Buster, sudah end-of-life). Gate 3 gagal dengan exit code 1 karena Trivy menemukan CVE HIGH/CRITICAL. Ringkasan jenis temuan: [ISI dari `trivy-image-report.json`: jumlah HIGH, jumlah CRITICAL, dan 3-5 contoh CVE beserta paketnya, misalnya paket glibc/openssl/libcurl].

**Mengapa migrasi ke `python:3.12-slim` memitigasi:**

- Debian yang lebih baru dan masih mendapat patch keamanan, sehingga CVE lama sudah tertutup.
- Varian `slim` hanya memuat paket minimum, jadi permukaan serangan lebih kecil.
- Python 3.12 masih dalam dukungan aktif, sedangkan 3.8 sudah end-of-life.
- Hasil: Gate 3 kembali hijau (SC-04).

**Catatan klasifikasi:** CVSS v3.1 membagi tingkat keparahan menjadi LOW (0,1-3,9), MEDIUM (4,0-6,9), HIGH (7,0-8,9), dan CRITICAL (9,0-10,0). Gate diatur pada `HIGH,CRITICAL` karena kedua tingkat ini dapat dieksploitasi dengan dampak besar terhadap kerahasiaan, integritas, atau ketersediaan.

**Perbedaan `trivy fs` dan `trivy image`:** pada scan lokal, `trivy fs` melaporkan 0 temuan (hanya membaca `requirements.txt` dan Dockerfile), sedangkan `trivy image` menemukan 12 HIGH karena membongkar seluruh layer image, termasuk paket OS dan dependensi transitif. Pada Skenario B, Gate 2 (Trivy FS) tetap hijau sementara Gate 3 merah, yang menegaskan bahwa kedua scan memeriksa objek yang berbeda.

### 2.3 Jawaban 3 Kasus Troubleshooting Tahap 4

**1. Peran `fetch-depth: 0`.** Secara default `actions/checkout` hanya mengambil satu commit terakhir (shallow clone). Pada PR yang berisi beberapa commit, Gitleaks tidak dapat melihat commit sebelumnya, sehingga secret yang ditulis lalu dihapus di commit berikutnya lolos tanpa terdeteksi, padahal masih ada di riwayat `.git`. Dengan `fetch-depth: 0` seluruh riwayat tersedia. Buktinya, log Gate 1 menunjukkan `2 commits scanned`.

**2. Kondisi `if: always()`.** GitHub Actions melewati langkah-langkah berikutnya setelah satu langkah gagal. Trivy dengan `exit-code: '1'` sengaja gagal saat menemukan CVE HIGH/CRITICAL. Tanpa `if: always()`, langkah `upload-artifact` dan `upload-sarif` dilewati sehingga laporan JSON/SARIF hilang tepat saat paling dibutuhkan sebagai bukti audit.

**3. Branch Protection Rules.** Pada *Settings, Branches (atau Rulesets)*, buat aturan untuk `main` dengan: *Require a pull request before merging*, *Require status checks to pass before merging* (pilih Gate 1, Gate 2, Gate 3), *Require branches to be up to date before merging*, dan *Do not allow bypassing the above settings* (termasuk administrator). Dengan begitu tombol Merge terkunci selama ada check berstatus merah.

### 2.4 Temuan Tambahan Selama Praktikum

1. **Versi `trivy-action@0.28.0` pada modul sudah tidak dapat di-resolve** (job gagal pada *Set up job*). Tag pada repositori `trivy-action` dimigrasikan ke awalan `v`. Solusi: menggunakan `aquasecurity/trivy-action@v0.36.0`.
2. **Key contoh AWS berakhiran `EXAMPLE` tidak terdeteksi Gitleaks** karena masuk allowlist bawaan (Gate 1 tetap hijau). Untuk simulasi, digunakan key tiruan lain yang tidak termasuk allowlist, dan Gate 1 gagal sesuai harapan.
3. **Modul hanya memuat Gate 1 dan Gate 2 pada contoh YAML dan terdapat salah ketik `upload artifact`.** Gate 3 dan langkah unggah SARIF dilengkapi sendiri.
4. **`github/codeql-action/upload-sarif` diperbarui ke `v4`** karena v3 dijadwalkan pensiun.

---

## 3. Bukti Screenshot & Logbook Pengujian (SC-01 s.d. SC-05)

### SC-01 - Pemindaian lokal Gitleaks & Trivy Image v1.0.0
![SC-01](docs/screenshots/sc01-tahap1-local-trivygitleaks.png)

### SC-02 - Gate 1 memblokir mock secret
![SC-02](docs/screenshots/sc02-tahap3-gitleaks-blocked.png)

### SC-03 - Gate 3 membatalkan pipeline pada base image rentan
![SC-03](docs/screenshots/sc03-tahap3-trivy-cve-aborted.png)

### SC-04 - Remediasi, seluruh gate hijau
![SC-04](docs/screenshots/sc04-tahap3-remediated-passed.png)

### SC-05 - Latihan mandiri: custom rule Gitleaks dan Semgrep SAST
![SC-05](docs/screenshots/sc05-tahap5-mandiri-custom-rules.png)

### Tabel Logbook Verifikasi Security Gate

| Kode Uji | Skenario Pengujian | Bukti Screenshot | Indikator Verifikasi | Status |
|---|---|---|---|---|
| SEC-01 | Pemindaian lokal Gitleaks & Trivy Image v1.0.0 | sc01-tahap1-local-trivygitleaks.png | 0 secret bocor dan 0 CVE HIGH/CRITICAL pada image (setelah perbaikan starlette dan OS) | PASS |
| SEC-02 | Simulasi injeksi mock secret AWS | sc02-tahap3-gitleaks-blocked.png | Gate 1 FAILED (exit code 1), `leaks found: 1`, PR terblokir | PASS |
| SEC-03 | Simulasi base image rentan (`python:3.8.5-buster`) | sc03-tahap3-trivy-cve-aborted.png | Gate 3 ABORTED (exit code 1) + laporan JSON | PASS |
| SEC-04 | Remediasi base image & ekspor laporan SARIF/JSON | sc04-tahap3-remediated-passed.png | Seluruh 3 gate hijau dan artefak laporan terunggah | PASS |
| SEC-05 | Studi kasus mandiri: custom rule `.gitleaks.toml` dan SAST | sc05-tahap5-mandiri-custom-rules.png | Token `UNDIKNAS-SEC-*` dan `shell=True` terdeteksi dan diblokir | [PASS/FAIL] |

---

## 4. Ringkasan Arsitektur Pipeline

Workflow: `.github/workflows/devsecops.yml`, aktif pada `push` dan `pull_request` ke `main`.

| Gate | Instrumen | Objek yang diaudit | Penegakan |
|---|---|---|---|
| Gate 1 | Gitleaks (`fetch-depth: 0`, aturan kustom `.gitleaks.toml`) | Seluruh riwayat commit | Gagal bila ditemukan secret |
| Gate 2 | Semgrep SAST + Trivy FS (`vuln,misconfig`) | Kode sumber, dependensi, Dockerfile | `exit-code: '1'` untuk HIGH,CRITICAL |
| Gate 3 | Trivy Image | Layer OS dan pustaka pada image hasil build | `exit-code: '1'` untuk HIGH,CRITICAL, laporan JSON dan SARIF diunggah dengan `if: always()` |

Tidak ada `continue-on-error` pada langkah scan mana pun, sehingga gate tidak dapat di-bypass secara manual.

## 5. Berkas Audit

- `trivy-image-report.json` (dilampirkan pada slot LMS Praktikum Lab 7)
- Artifact pada GitHub Actions: `trivy-image-audit-artifacts`, `trivy-fs-audit-artifacts`, `gitleaks-results.sarif`
