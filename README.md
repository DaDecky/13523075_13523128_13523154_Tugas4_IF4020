# IF4020 FHE Store

Toko daring dengan antarmuka web lokal dan server REST terpisah. Klien menangani kunci, enkripsi, dan dekripsi. Server menyimpan saldo dan transaksi terenkripsi di SQLite serta menghitung tagihan pada ciphertext CKKS.

## Teknologi dan dependensi

- **Bahasa & runtime:** Python 3.13 (manajemen paket dengan `uv` dan dependensi terkunci di `uv.lock`)
- **Pustaka CKKS:** `tenseal==0.3.18` (Microsoft SEAL dengan optimasi NTT dan pemeriksaan keamanan 128-bit bawaan) serta dependensi transitif `numpy==2.5.5`
- **Server REST & klien lokal:** `http.server.ThreadingHTTPServer` dari pustaka standar Python
- **Penyimpanan persisten:** SQLite (`sqlite3`)
- **GUI web & dokumentasi API:** HTML5, CSS3, dan JavaScript statis tanpa framework eksternal

## Menjalankan secara lokal

Gunakan Python 3.13 dan uv. Dari root repositori, jalankan masing-masing perintah di terminal berbeda.

```sh
uv run --locked if4020-fhe-store
uv run --locked if4020-fhe-client
```

Buka GUI di http://127.0.0.1:8080. Masukkan ID akun baru, pilih profil CKKS, lalu aktifkan akun. Setelah itu, gunakan tombol cek saldo, topup, pembelian, dan muat riwayat. GUI menampilkan hasil dekripsi dan potongan Base64 dari ciphertext terkait.

Server menyediakan API di `127.0.0.1:8000` dan menggunakan `store-ckks.sqlite3` secara default. Gunakan `if4020-fhe-store --database PATH` untuk memilih basis data. Klien menyediakan opsi `--server URL`, `--port PORT`, dan `--key-dir PATH`.

## Kunci dan profil CKKS

GUI menyimpan kunci akun di `~/.local/share/if4020-fhe-store/keys/`. Untuk melanjutkan setelah kedua proses dimulai ulang, masukkan ID akun yang sama dan klik **Cek saldo**. Untuk memindahkan kunci, gunakan **Ekspor kunci** dan **Impor kunci** dengan ID akun yang sama. Jika ada kunci lokal yang berbeda, impor hanya dapat menggantinya setelah klien membuka saldo akun di server dengan kunci impor.

Berkas `if4020-keys.json` memakai format versi 1. Isinya mencakup ID akun, profil, konteks publik dan evaluasi, serta konteks privat dalam format serialisasi TenSEAL. Simpan berkas ekspor di perangkat klien karena memuat secret key. Server hanya menerima konteks publik gabungan yang memuat parameter, public key, dan relinearization key.

Kedua profil menggunakan pemeriksaan parameter dan NTT bawaan Microsoft SEAL melalui TenSEAL 0.3.18. [Dokumentasi TenSEAL](https://github.com/OpenMined/TenSEAL).

| Profil | Derajat polinomial | Bit modulus | Skala |
| --- | ---: | --- | ---: |
| Balanced | 8192 | 60, 18, 40, 40, 60 | 2⁴⁰ |
| Compact | 8192 | 60, 18, 38, 38, 60 | 2³⁸ |

Tagihan dihitung sebagai `(harga × kuantitas × (1 − diskon persentase)) − potongan tetap`. TenSEAL menjalankan relinearization dan rescaling otomatis setelah setiap perkalian. Auto modulus switching menyelaraskan level operand sebelum operasi berikutnya. Metadata memakai tiga slot berurutan untuk ID produk, kuantitas, dan ID diskon. Klien membulatkan ID ke bilangan bulat terdekat jika selisihnya paling banyak 0,01. Nilai uang hasil dekripsi bersifat aproksimasi dan GUI menampilkannya dengan dua angka desimal. Pembelian tetap diproses ketika saldo akhirnya negatif. Client menolak transaksi dengan total nonpositif agar potongan tetap tidak dapat mengubah pembelian menjadi kredit saldo.

Server tidak mendekripsi ciphertext untuk memvalidasi tanda nominal atau konsistensi metadata terenkripsi terhadap field terbuka. Pemanggil API langsung harus dipercaya; fingerprint saldo hanya mencegah pembaruan terhadap saldo yang sudah berubah dan bukan autentikasi ciphertext.

## REST API

Permintaan POST menggunakan JSON. Nilai sensitif dikirim sebagai string Base64. Ciphertext memakai fingerprint konteks 32 byte diikuti serialisasi vektor TenSEAL. Fingerprint membantu mendeteksi konteks akun yang keliru dan tidak menyediakan autentikasi ciphertext.

| Metode dan rute | Masukan | Keluaran |
| --- | --- | --- |
| `POST /activate` | `user_id`, `artifacts` berisi `parameter_profile` dan `context`, serta `initial_balance` | `user_id`, `balance` |
| `GET /balance?user_id=...` | ID akun | `user_id`, `balance` |
| `POST /topup` | `user_id`, `amount_ciphertext` | `user_id`, `balance` |
| `POST /transact` | `user_id`, `product_id`, `discount_id`, `quantity_ciphertext`, `metadata_ciphertext` | `transaction_id`, `total`, `balance` |
| `GET /transactions?user_id=...` | ID akun | `transactions` berisi ID, saldo, dan metadata transaksi |
| `GET /catalog` | — | `products` dan `discounts` dengan ID numerik sebagai kunci |

Riwayat menyertakan `metadata` sebagai string JSON. Entri topup memuat ciphertext nominal pada `amount`. Entri pembelian memuat ciphertext pada `quantity`, `metadata`, dan `total`. Respons sukses menggunakan HTTP 200. Permintaan tidak valid dan akun yang belum diaktifkan menghasilkan HTTP 400. Nama layanan `GetTransact` pada spesifikasi dipetakan ke `GET /transactions` pada server; local GUI membungkusnya sebagai `POST /history`.

### Bonus SIMD batching dan dokumentasi API

Endpoint bonus `POST /batch-transact` mengevaluasi 1–4096 tagihan dalam satu ciphertext CKKS vektor (kapasitas maksimum `N / 2 = 4096` slot untuk `N = 8192`). `orders` berisi pasangan `product_id` dan `discount_id` terbuka; kuantitas dikirim sebagai satu `quantity_ciphertext` dengan jumlah slot yang sama. Urutan slot bersifat 0-based: slot ke-`i` pada `quantity_ciphertext` dan `total_ciphertext` berkorespondensi langsung dengan `orders[i]`. Padding tidak digunakan: jumlah slot harus sama persis dengan `len(orders)`. Permintaan dengan `orders` kosong (`0`), melebihi kapasitas (`> 4096`), atau jumlah slot tidak cocok ditolak dengan HTTP `400 Bad Request` tanpa mengubah data akun. Harga, faktor diskon, dan potongan tetap dienkripsi server sebagai vektor, lalu dua perkalian ciphertext–ciphertext diikuti relinearization dan rescaling otomatis dilakukan per slot. Endpoint hanya mengembalikan ciphertext total dan tidak mengubah saldo atau riwayat.

Klien menyediakan `StoreClient.batch_transact(user_id, orders, quantities)` dan mengembalikan total terdekripsi per slot. Pengujian 2 dan 8 tagihan serta pengujian batas kapasitas ada di `tests/test_native_client.py`.

Dokumentasi REST API (lengkap dengan deskripsi, tipe parameter input/output, dan contoh penggunaan) tersedia secara publik di [GitHub Pages](https://dadecky.github.io/13523075_13523128_13523154_Tugas4_IF4020/api/) dan sumbernya berada di [`docs/api/index.html`](docs/api/index.html). Dokumentasi dibuat sebagai halaman HTML5/CSS3 statis tanpa dependensi build eksternal, lalu dipublikasikan otomatis melalui GitHub Actions (`.github/workflows/pages.yml`) ke GitHub Pages.

Klien mengirim `balance_fingerprint` pada topup dan pembelian untuk memastikan server memakai saldo yang sama dengan yang diperiksa klien. Nilainya adalah SHA-256 dari string Base64 saldo yang diperoleh lewat `GET /balance`. Field ini opsional untuk pemanggil API langsung. Jika fingerprint berbeda, server mengembalikan HTTP 409 tanpa mengubah saldo atau riwayat. Pemeriksaan nominal berlangsung di klien karena server hanya menerima nilai terenkripsi.

## Pengujian

```sh
uv run --locked python -m unittest discover -s tests -v
uv run --locked python -m compileall -q src tests
```

Tes integrasi menjalankan API dan endpoint GUI lewat HTTP dengan kedua profil. Skenarionya mencakup topup desimal, transaksi tanpa diskon dan dengan tiap jenis diskon, saldo negatif, serta pemulihan saldo dan riwayat dari kunci ekspor setelah restart.

### Skenario U01–U10, akurasi, dan benchmark

Skrip berada di `tests/harness/` dan menjalankan server sebagai proses terpisah dengan basis data SQLite sementara. Nilai acuan dan hasil dekripsi hanya ditulis ke berkas hasil di klien, tidak pernah dikirim ke server.

```sh
uv run --locked python tests/harness/scenarios.py    # U01–U10, ±30 detik
uv run --locked python tests/harness/accuracy.py     # 5 rangkaian transaksi per profil, ±30 detik
uv run --locked python tests/harness/benchmark.py    # dua profil, ±3 menit
uv run --locked python tests/harness/batch_benchmark.py # SIMD batch vs scalar 8x

```
`scenarios.py` dapat menerima ID tertentu, misalnya `scenarios.py U03 U08`. `benchmark.py` dapat menerima `--profile balanced` atau `--profile compact`.

| Berkas hasil | Isi |
| --- | --- |
| `tests/results/scenarios/U01.json` … `U10.json` | Masukan, langkah, hasil yang diharapkan, hasil aktual, dan data mentah tiap skenario |
| `tests/results/scenarios/summary.md` | Tabel ringkas U01–U10 |
| `tests/results/scenarios/json_examples.json` | Contoh JSON permintaan dan respons; nilai sensitif berupa ciphertext Base64 |
| `tests/results/accuracy/steps_<profil>.csv` | Hasil dekripsi mentah (sebelum pembulatan), acuan `Decimal`, galat absolut dan relatif untuk setiap perubahan saldo |
| `tests/results/accuracy/summary.md` | Galat maksimum per rangkaian |
| `tests/results/benchmark/raw_timings_<profil>.csv` | Seluruh sampel waktu (ns) |
| `tests/results/benchmark/sizes_<profil>.csv` | Ukuran parameter, kunci, dan ciphertext dalam biner dan Base64 |
| `tests/results/benchmark/summary.md` | Median, P95, dan ukuran artefak untuk kedua profil |
| `tests/results/benchmarking/raw_timings_<profil>.csv` | Seluruh sampel waktu (ns) perbandingan SIMD batch 8 slot vs scalar 8× |
| `tests/results/benchmarking/summary.json`, `summary.md` | Perbandingan waktu evaluasi server, end-to-end HTTP, dan ukuran biner/Base64 SIMD batch vs scalar 8× |

Toleransi galat ditetapkan sebelum pengujian: nilai segar dan `Enc(0)` paling jauh 0,001 dari acuan, lalu setiap topup atau pembelian menambah batas sebesar 10⁻⁵ × nominalnya. Kuantitas pada metadata harus berada dalam 0,001, dan ID dibulatkan jika selisihnya paling banyak 0,01. Galat relatif tidak dihitung saat acuan bernilai nol. Accuracy suite terbaru mencatat 9/10 rangkaian lulus; `compact/S5 saldo negatif` tetap gagal terhadap toleransi karena bias rescale setelah potongan tetap.

Benchmark menjalankan 5 putaran pemanasan dan 30 putaran terukur dengan `time.perf_counter_ns`. P95 memakai metode nearest-rank, yaitu elemen ke-⌈0,95n⌉ pada data terurut. Evaluasi server diukur tanpa jaringan dan basis data. TenSEAL menggabungkan multiply, relinearization, dan rescaling dalam satu operasi, sehingga ketiga langkah itu juga diukur terpisah melalui `tenseal.sealapi`. Waktu end-to-end mencakup enkripsi, HTTP, SQLite, dan dekripsi. Varian `_app` juga mencakup pemeriksaan saldo dan katalog yang dilakukan klien sebelum mengirim permintaan.

Mode `--simulate` tidak lagi menjadi entry point runtime. `CKKSAdapter` dan `tests/results/simulation.txt` dipertahankan hanya untuk compatibility test lama; adapter tersebut menyimpan nilai simulasi di payload dan tidak memenuhi confidentiality boundary FHE. Submission dan deployment wajib menggunakan `TenSEALAdapter`.
