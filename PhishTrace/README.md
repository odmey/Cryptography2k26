# PhishTrace

**PhishTrace: Design and Implementation of a Cryptographic-Based Email Forensics System for Evidence Integrity and Investigation Report Authentication**

PhishTrace adalah aplikasi desktop berbasis **Java Swing** dan **Java Cryptography Architecture (JCA)** tanpa dependensi eksternal maupun build tool (tanpa Maven/Gradle). Aplikasi ini menganalisis file email `.eml` secara lokal (offline) dan mengamankan bukti digital menggunakan enkripsi terautentikasi serta tanda tangan digital.

## Persyaratan Lingkungan
- **JDK 17 atau lebih baru** (diuji pada JDK 21)
- Sistem operasi Windows (atau OS lain dengan `keytool` pada `JAVA_HOME/bin`)
- Visual Studio Code atau terminal standar

## Struktur Proyek
```
PhishTrace/
├── src/
│   └── phishtrace/
│       ├── Main.java                       # Titik masuk aplikasi (EDT)
│       ├── crypto/
│       │   ├── EncryptionService.java      # AES-256-GCM & RSA-OAEP
│       │   ├── HashService.java            # SHA-256 (byte[] & streaming Path)
│       │   ├── KeyManagementService.java   # PKCS12 KeyStore (enc, sign), backup & restore
│       │   └── SignatureService.java       # RSA-PSS (SHA-256, MGF1-SHA-256, salt 32)
│       ├── service/
│       │   ├── EmailParser.java            # Parser .eml & MIME aman
│       │   ├── EvidenceService.java        # Pembuatan & verifikasi paket bukti
│       │   └── PhishingAnalyzer.java       # Analisis indikator phishing berbasis aturan
│       └── ui/
│           └── MainFrame.java              # Antarmuka Swing berbasis SwingWorker
├── tests/
│   ├── AnalyzerTest.java                   # Pengujian parser & analyzer
│   ├── SecurityTest.java                   # Pengujian kriptografi, key mgmt & integritas bukti
│   ├── Benchmark.java                      # Benchmark performa operasi kriptografi
│   └── Evaluate.java                       # Evaluasi ambang suspicion score pada dataset/
├── dataset/                                # Contoh email legit & phishing
├── samples/                                # Contoh email uji (.eml)
└── README.md
```

## Algoritma Kriptografi
- **Hashing Integritas:** `SHA-256` (mendukung `byte[]` dan streaming `Path` untuk file besar)
- **Enkripsi Bukti:** `AES-256-GCM` (`AES/GCM/NoPadding`, nonce acak 12 byte dari `SecureRandom`, tag autentikasi 128 bit, AAD berupa `caseId` UTF-8)
- **Pembungkusan Kunci (Key Wrapping):** `RSA-OAEP` (`RSA/ECB/OAEPPadding`, SHA-256, MGF1-SHA-256) dengan kunci RSA 3072 bit
- **Tanda Tangan Digital:** `RSASSA-PSS` (SHA-256, MGF1-SHA-256, salt length 32 byte, trailer 1) dengan kunci RSA 3072 bit
- **Penyimpanan Kunci:** KeyStore `PKCS12` dengan dua pasangan kunci terpisah (`enc` dan `sign`)

## Alur Kerja Utama

### 1. Parsing Email (`EmailParser`)
- Membatasi ukuran email (maks. 25 MB), panjang body, jumlah/ukuran lampiran, jumlah bagian MIME, dan kedalaman nesting (maks. 10).
- Mempertahankan header duplikat (`Received`, `Authentication-Results`, dll.).
- Mendukung `multipart/*`, `multipart/alternative`, nested multipart, `base64`, `quoted-printable`, RFC 2047 encoded-word, RFC 2231 `filename*` / continuation, dan nested `message/rfc822`.
- Menangani input/encoding malformed secara aman tanpa crash.
- Menyanitasi nama lampiran dari path traversal (`../`, `\`, karakter kontrol).
- Tidak pernah mengeksekusi lampiran maupun membuka URL.

### 2. Analisis Phishing (`PhishingAnalyzer`)
- Analisis berbasis aturan secara offline (tanpa permintaan HTTP/jaringan).
- Mendeteksi: ketidaksesuaian `From`/`Reply-To`/`Return-Path`, URL alamat IP (IPv4, IPv6, desimal tervalidasi, heksadesimal, oktal), trik `@`, URL shortener, lookalike domain, punycode (`xn--`) dan karakter non-ASCII, URL tanpa protokol (`www.`), ketidaksesuaian teks tautan HTML dengan tujuan `href`, indikator `Authentication-Results` (`spf/dkim/dmarc=fail` dan `softfail`), ekstensi lampiran berisiko, dan kata kunci urgensi/kredensial.
- Menggunakan subset Public Suffix List bawaan (mis. `co.id`, `ac.id`, `co.uk`, `com.au`) tanpa dependensi eksternal.
- **Catatan:** `Suspicion score` (0–100) merupakan indikator kecurigaan berbasis aturan, **bukan probabilitas** atau vonis final.

### 3. Pengamanan Paket Bukti (`EvidenceService.secure`)
1. Membuat `caseId` unik (`CASE-<UUID>`).
2. Menghitung `SHA-256` email asli.
3. Membuat kunci `AES-256` dan nonce acak 12 byte.
4. Mengenkripsi email asli dengan `AES-256-GCM` (AAD = `caseId`).
5. Menyusun `report.txt` hasil analisis dan metadata kriptografi.
6. Membungkus kunci AES dengan `RSA-OAEP` menggunakan public key `enc`.
7. Menyusun `manifest.properties` (versi 2) dan menandatanganinya dengan `RSA-PSS` menggunakan private key `sign` (`manifest.sig`).
8. Menulis seluruh file ke direktori sementara terlebih dahulu lalu memindahkannya secara atomik ke `evidence/CASE-...`.

### 4. Verifikasi Paket Bukti (`EvidenceService.verify`)
Paket dinyatakan **VALID** hanya jika seluruh pemeriksaan berikut lolos:
1. Struktur direktori tepat berisi `evidence.enc`, `report.txt`, `manifest.properties`, `manifest.sig` (tanpa file hilang, file tambahan, subfolder, atau symlink).
2. Tanda tangan `manifest.sig` valid terhadap `manifest.properties`.
3. Parsing manifest ketat (tidak ada field hilang, tidak dikenal, duplikat, atau rusak).
4. Versi paket, `encKeyId`, `signKeyId`, format `caseId`, kesesuaian nama folder, format SHA-256, dan timestamp valid.
5. Hash `report.txt` cocok dengan `reportSha256`.
6. Panjang nonce tepat 12 byte dan `wrappedKey` valid.
7. Unwrap kunci AES dan dekripsi `AES-256-GCM` berhasil.
8. Hash email hasil dekripsi cocok dengan `evidenceSha256`.

### 5. Manajemen Kunci (`KeyManagementService`)
- Hanya menerima alias eksplisit `"enc"` dan `"sign"`; alias lain langsung ditolak (`IllegalArgumentException`).
- Password ditangani sebagai `char[]` tanpa dikonversi menjadi `String`, dan diisi nol setelah digunakan.
- Pembuatan KeyStore baru menggunakan file sementara yang dibersihkan jika proses gagal.
- Memvalidasi konsistensi modulus antara public key dan private key RSA.
- Menyediakan metode `backup()` dan `restore()` yang aman dengan pemeriksaan integritas dan perlindungan timpa file.

## Cara Kompilasi & Menjalankan
Jalankan dari folder proyek `PhishTrace`:

```powershell
# Kompilasi aplikasi
javac -encoding UTF-8 -d out src/phishtrace/Main.java src/phishtrace/crypto/*.java src/phishtrace/service/*.java src/phishtrace/ui/*.java

# Jalankan GUI PhishTrace
java -cp out phishtrace.Main
```

## Cara Menjalankan Pengujian
```powershell
# Kompilasi seluruh test
javac -encoding UTF-8 -cp out -d out tests/AnalyzerTest.java tests/SecurityTest.java tests/Benchmark.java tests/Evaluate.java

# Jalankan unit/security/analyzer tests
java -cp out AnalyzerTest
java -cp out SecurityTest
java -cp out Evaluate 30

# Opsional: benchmark performa (hasil di results/benchmark.csv)
java -cp out Benchmark
```

## Panduan Pengguna (UI Terbaru)
Antarmuka `MainFrame` dilengkapi header banner, 3 kartu status real-time (**Email Aktif**, **Status Paket Bukti**, **KeyStore PKCS12**), konsol log terbingkai, serta indikator progres `SwingWorker` agar aplikasi tidak freeze saat operasi berjalan.

1. **Import .eml**: pilih file `.eml` untuk parsing dan analisis indikator phishing.
2. **Amankan Bukti**: masukkan password KeyStore (min. 6 karakter ASCII); paket bukti disimpan di `evidence/CASE-...`.
3. **Verifikasi Paket**: pilih folder `CASE-...`; seluruh pemeriksaan kriptografi dan struktur dijalankan di background thread.
4. **Backup KeyStore**: simpan salinan KeyStore ke lokasi terpisah; aplikasi meminta konfirmasi sebelum menimpa file yang sudah ada.
5. **Ekspor Email**: tombol ini hanya aktif setelah verifikasi paket berhasil.
6. **Bersihkan**: membersihkan tampilan log di konsol tanpa menghapus file atau kunci.

**PENTING:** Jika KeyStore atau passwordnya hilang, paket bukti terenkripsi **tidak dapat dipulihkan**.

## Ringkasan Hasil Pengujian Terbaru
- **Kompilasi (`javac` JDK 21.0.8):** PASS (0 error, 0 warning)
- **`SecurityTest`:** PASS (**45/45**) — kriptografi, manajemen kunci, alias ketat, backup/restore, integritas paket bukti
- **`AnalyzerTest`:** PASS (**18/18**) — parser MIME/`message/rfc822`, sanitasi lampiran, indikator phishing
- **`Evaluate 30`:** PASS (sanity check 2 sampel: `TP=1, FP=0, FN=0, TN=1`; bukan evaluasi akurasi statistik)
- **`Benchmark`:** PASS — data tersimpan di `results/benchmark.csv` (10 KB–10 MB, rata-rata 10 repetisi setelah 3 warm-up)
- **Pengujian GUI Manual (`GUI-01` s.d. `GUI-07`):** PASS (**7/7**) — buka aplikasi, import `.eml`, analisis phishing, enkripsi bukti, verifikasi paket valid, deteksi manipulasi laporan, dan ekspor email. *(Catatan: salah satu eksekusi analisis phishing teramati membutuhkan ~60 detik; disarankan untuk profiling lanjutan.)*

## Repositori & Dokumen
- **Repositori:** `https://github.com/odmey/Cryptography2k26.git`
- **Paper Konferensi (IEEE, 3 halaman):** `PhishTrace_Revised_Conference_Paper.docx` / `PhishTrace_Revised_Conference_Paper.pdf`

## Threat Model & Keterbatasan
- Tanda tangan `RSA-PSS` membuktikan bahwa manifest tidak diubah sejak ditandatangani oleh private key dalam KeyStore lokal, namun **tidak membuktikan identitas dunia nyata** tanpa PKI/CA tepercaya.
- KeyStore lokal tidak memiliki mekanisme rotasi kunci maupun pemeriksaan masa berlaku/pencabutan sertifikat.
- Header `Authentication-Results` (SPF/DKIM/DMARC) diperlakukan sebagai klaim header dan **tidak diverifikasi ulang** melalui DNS/jaringan.
- Subset Public Suffix List di `PhishingAnalyzer` mencakup ccTLD umum dan bukan daftar PSL penuh dari Mozilla.
- File contoh di `dataset/` hanya untuk pengujian dasar dan tidak cukup untuk mengukur akurasi deteksi statistik.
- Aplikasi tidak menyertakan ekspor PDF maupun basis data eksternal.
