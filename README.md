# apk2py

CLI modular untuk mengekstrak, menganalisis, dan menterjemahkan berkas APK
(Android Package) menjadi representasi kode Python. Dibangun dengan arsitektur
modular dan penanganan error yang kuat agar tidak crash ketika menghadapi berkas
APK yang korup atau terobfuskasi.

## Fitur utama

1. **Ekstraksi APK** — membuka struktur ZIP berkas APK, memisahkan
   `AndroidManifest.xml` dan semua berkas `classesN.dex`, dengan deteksi berkas
   korup dan batas ukuran agar aman untuk input yang tidak terpercaya.
2. **Parsing AndroidManifest.xml** — mendukung XML teks dan format biner AXML
   (string pool, chunk XML). Mengambil nama paket, versi (version code/name),
   `uses-permission`, `uses-sdk`, serta komponen aplikasi (activity, service,
   receiver, provider).
3. **Parsing dan terjemahan DEX** — mengurai header DEX, tabel string/type/
   proto/field/method, `class_defs`, `class_data` (delta/uleb128), dan
   mendisassemble ~100 opcode Dalvik ke representasi Python terstruktur
   (kelas, field, method dengan parameter dan tipe kembali).
4. **CLI** — argparse dengan output teks atau JSON, opsi ekstraksi ke direktori,
   mode interaktif (menu), dan dukungan `--no-manifest` / `--no-dex`.
5. **Error handling** — semua exception ditangkap per-unit (berkas, manifest,
   DEX, method), dicatat sebagai peringatan, dan hasil parsial tetap dikembalikan
   alih-alih crash.

## Struktur proyek

```
apk2py/
├── apk2py/           # paket inti
│   ├── __init__.py   # versi dan ekspor publik
│   ├── __main__.py   # entri python -m apk2py
│   ├── cli.py        # antarmuka baris perintah (argparse)
│   ├── decompiler.py # terjemahan DEX -> representasi Python
│   ├── dex.py        # parser bytecode DEX
│   ├── exceptions.py # hierarki exception
│   ├── extractor.py  # ekstraksi arsip APK (ZIP)
│   ├── manifest.py   # parser AndroidManifest (XML + AXML)
│   ├── models.py     # model data (ApkInfo, DexClass, dst)
│   └── utils.py      # utilitas penanda akses, deskriptor, dll.
├── tests/            # unit test
├── requirements.txt  # hanya pustaka standar Python
├── .gitignore
└── README.md
```

## Instalasi

Tidak ada dependensi eksternal. Hanya perlu Python (3.10+ disarankan):

```bash
git clone https://github.com/kqkqku86-2/apk2py.git
cd apk2py
```

## Penggunaan CLI

```bash
# Analisis berkas APK, laporan teks
python3 -m apk2py aplikasi.apk

# Laporan JSON
python3 -m apk2py aplikasi.apk -o json

# Ekstrak isi APK ke direktori
python3 -m apk2py aplikasi.apk -d hasil_ekstraksi

# Lewati parsing manifest atau DEX
python3 -m apk2py aplikasi.apk --no-manifest --no-dex

# Mode interaktif (menu)
python3 -m apk2py -i aplikasi.apk

# Lihat versi
python3 -m apk2py --version
```

## Menjalankan tes

```bash
python3 -m unittest discover -s tests -v
```

Semua tes menggunakan fixture bertenaga (APK dan DEX buatan), tidak memerlukan
berkas APK asli.

## Penanganan berkas korup

Input yang tidak valid (bukan ZIP, DEX rusak, manifest biner yang tidak
dikenali, dll.) ditangani dengan tangkap exception per-unit. Alat mencatat
peringatan dan mengembalikan hasil parsial, bukan crash dengan traceback.

## Lisensi

MIT