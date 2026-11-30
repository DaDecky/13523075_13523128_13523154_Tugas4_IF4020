# IF4020 FHE Store

Toko daring dengan antarmuka web lokal dan server REST terpisah. Klien menangani kunci, enkripsi, dan dekripsi. Server menyimpan saldo dan transaksi terenkripsi di SQLite serta menghitung tagihan pada ciphertext CKKS.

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

Tagihan dihitung sebagai `(harga × kuantitas × (1 − diskon persentase)) − potongan tetap`. TenSEAL menjalankan relinearization dan rescaling otomatis setelah setiap perkalian. Auto modulus switching menyelaraskan level operand sebelum operasi berikutnya. Metadata memakai tiga slot berurutan untuk ID produk, kuantitas, dan ID diskon. Klien membulatkan ID ke bilangan bulat terdekat jika selisihnya paling banyak 0,01. Nilai uang hasil dekripsi bersifat aproksimasi dan GUI menampilkannya dengan dua angka desimal. Pembelian tetap diproses ketika saldo akhirnya negatif.

Profil untuk akun baru menyisakan modulus data 60-bit dan 18-bit setelah kedua rescale. Akun dengan kunci lama tetap memakai rantai modulus aslinya. Sebelum mengirim topup atau pembelian, klien memeriksa nominal terkait dan proyeksi saldo terhadap batas konservatif `Q / (4 × skala)`, dengan `Q` hasil kali modulus data yang tersisa setelah dua rescale. Saldo lama yang sudah mengalami wraparound tidak dapat dipulihkan hanya dari ciphertext saldo.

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

Riwayat menyertakan `metadata` sebagai string JSON. Entri topup memuat ciphertext nominal pada `amount`. Entri pembelian memuat ciphertext pada `quantity`, `metadata`, dan `total`. Respons sukses menggunakan HTTP 200. Permintaan tidak valid dan akun yang belum diaktifkan menghasilkan HTTP 400.

Klien mengirim `balance_fingerprint` pada topup dan pembelian untuk memastikan server memakai saldo yang sama dengan yang diperiksa klien. Nilainya adalah SHA-256 dari string Base64 saldo yang diperoleh lewat `GET /balance`. Field ini opsional untuk pemanggil API langsung. Jika fingerprint berbeda, server mengembalikan HTTP 409 tanpa mengubah saldo atau riwayat. Pemeriksaan nominal berlangsung di klien karena server hanya menerima nilai terenkripsi.

## Pengujian

```sh
uv run --locked python -m unittest discover -s tests -v
uv run --locked python -m compileall -q src tests
```

Tes integrasi menjalankan API dan endpoint GUI lewat HTTP dengan kedua profil. Skenarionya mencakup topup desimal, transaksi tanpa diskon dan dengan tiap jenis diskon, saldo negatif, serta pemulihan saldo dan riwayat dari kunci ekspor setelah restart.

Server juga dapat dijalankan dengan `--simulate` untuk kompatibilitas dengan tes lama. Pada mode ini Base64 memuat angka asli. [Hasil tes simulasi sebelumnya](tests/results/simulation.txt).
