# Hasil skenario U01–U10

Toleransi (ditetapkan sebelum pengujian): Enc(0) dan nilai segar ≤ 0.001; setiap topup/pembelian menambah batas sebesar 1e-05 × |nominal|; kuantitas ≤ 0.001; pembulatan ID ≤ 0.01.

| ID | Kategori | Status | Hasil aktual |
| --- | --- | --- | --- |
| U01 | Aktivasi dan saldo awal | LULUS | balanced: ŷ=1.630e-10; compact: ŷ=6.621e-09; secret key tidak terkirim dan tidak tersimpan di server. |
| U02 | Persistensi kunci dan sesi | LULUS | Kedua profil: saldo 86500.00 dan 2 entri riwayat terbaca sama setelah restart, lewat impor maupun folder kunci lama; topup lanjutan berhasil. |
| U03 | Isolasi antarpengguna | LULUS | Saldo alice ŷ=49999.9597 (acuan 50000), bob ŷ=23249.9946 (acuan 23250.0). Klien bob ditolak: ciphertext key mismatch. Dekripsi langsung dengan kunci bob menghasilkan -5.707e+12, bukan 50000. Carol: dimuat, hasil 3308485226664.882. Topup alice dengan ciphertext bob: HTTP 400, saldo alice tidak berubah. |
| U04 | Topup berulang | LULUS | 14 topup lulus; galat absolut terbesar 1.130e-08 (compact, langkah 7). |
| U05 | Transaksi dan riwayat | LULUS | 10 pembelian dan 10 entri riwayat sesuai acuan; ID pulih tepat; galat tagihan terbesar 2.433e-01 (compact). Contoh acuan → balanced: t̂=22000.0181, saldo=77999.9819, compact: t̂=22000.0858, saldo=77999.9142. |
| U06 | Saldo tidak mencukupi | LULUS | balanced: ŷ=-40000.0403, ditandai negatif; compact: ŷ=-40000.1908, ditandai negatif |
| U07 | Batas kedalaman perkalian | LULUS | balanced: 2 perkalian dalam toleransi (chain 3→1); perkalian ke-3 ditolak (ValueError: scale out of bounds); compact: 2 perkalian dalam toleransi (chain 3→1); perkalian ke-3 TIDAK ditolak tetapi hasil rusak (ŷ=-8.447e+05, acuan 1.9965); perkalian ke-4 ditolak (ValueError: scale out of bounds) |
| U08 | Muatan dan ciphertext tidak valid | LULUS | 24/24 muatan rusak → HTTP 400 tanpa perubahan data. Balik 1 byte: 23/40 posisi masih dapat dimuat; server menerima salah satunya (HTTP 200, saldo -1.0119211365972325e+36 vs acuan 5000). Manipulasi homomorfik diterima (HTTP 200); saldo terdekripsi 1001000.00, bukan 1000. |
| U09 | Kunci evaluasi berbeda | LULUS | balanced: rk_A → 22000.0004; rk_B tidak ditolak, hasil -1.615e+12; rk profil lain ditolak; compact: rk_A → 22000.0018; rk_B tidak ditolak, hasil 1.803e+13; rk profil lain ditolak |
| U10 | Akun belum aktif | LULUS | GET /balance → 400, POST /topup → 400, POST /transact → 400, GET /transactions → 400; baris basis data untuk ghost: 0 akun, 0 riwayat. Klien: "Kunci akun belum ada di perangkat ini. Aktifkan akun baru atau impor kunci." |
