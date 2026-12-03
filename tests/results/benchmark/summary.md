# Hasil benchmark

Lingkungan: 13th Gen Intel(R) Core(TM) i7-13620H (4 CPU logis, 3.82 GiB), Linux-6.8.0-149-generic-x86_64-with-glibc2.35, Python 3.13.18, TenSEAL 0.3.18, 1 thread. Pemanasan 5x, diukur 30x, time.perf_counter_ns. P95 = nearest-rank (posisi ⌈0,95n⌉ pada data terurut).

## Waktu (ms)

| Metrik | balanced median | balanced P95 | compact median | compact P95 | Cakupan |
| --- | ---: | ---: | ---: | ---: | --- |
| `keygen.total` | 147.073 | 175.751 | 104.221 | 120.493 | generate_public_artifacts: parameter, sk, pk, rk + serialisasi konteks publik dan privat |
| `keygen.context_sk_pk` | 44.492 | 50.586 | 35.118 | 40.974 | ts.context(): parameter SEAL, kunci rahasia, kunci publik |
| `keygen.relin_keys` | 21.444 | 24.737 | 16.350 | 22.092 | generate_relin_keys() |
| `keygen.serialize` | 60.934 | 80.756 | 37.584 | 47.291 | serialisasi konteks publik (pk+rk) dan privat (sk) ke bytes |
| `client.encrypt_scalar` | 11.132 | 14.498 | 7.282 | 9.534 | encode + enkripsi 1 slot (satu pemanggilan ts.ckks_vector) |
| `client.encrypt_metadata` | 10.942 | 14.561 | 7.388 | 8.702 | encode + enkripsi 3 slot metadata |
| `client.serialize_b64` | 6.331 | 8.849 | 5.214 | 6.393 | serialisasi ciphertext + fingerprint + Base64 |
| `client.deserialize_b64` | 7.314 | 8.852 | 6.315 | 7.738 | Base64 decode + cek fingerprint + muat ciphertext |
| `client.decrypt_fresh` | 2.464 | 3.345 | 2.127 | 2.720 | dekripsi + decode ciphertext level awal |
| `client.decrypt_after_transact` | 1.271 | 2.214 | 1.064 | 1.428 | dekripsi + decode ciphertext saldo setelah Transact (level 1) |
| `server.deserialize` | 7.021 | 8.325 | 6.329 | 11.214 | muat ciphertext dari Base64 di server (cek fingerprint + TenSEAL load) |
| `server.topup_add` | 0.276 | 4.009 | 0.214 | 0.325 | Add saldo level awal + nominal |
| `server.topup_add_modswitch` | 0.360 | 0.644 | 0.343 | 0.466 | Add saldo level 1 + nominal level awal (auto mod switch) |
| `server.encrypt_price` | 16.009 | 17.933 | 15.050 | 18.928 | server mengenkripsi harga dengan pk akun |
| `server.encrypt_factor` | 16.438 | 19.407 | 15.784 | 18.469 | server mengenkripsi (1 − d) dengan pk akun |
| `server.encrypt_fixed` | 15.654 | 17.634 | 16.316 | 25.782 | server mengenkripsi potongan tetap dengan pk akun |
| `server.mult1_auto` | 11.365 | 16.795 | 12.881 | 15.827 | Mult harga × kuantitas (TenSEAL: multiply + relinearize + rescale) |
| `server.mult2_auto` | 7.190 | 11.344 | 7.017 | 10.264 | Mult subtotal × (1 − d) (TenSEAL: mod switch operand + multiply + relinearize + rescale) |
| `server.sub_fixed` | 0.361 | 0.777 | 0.257 | 0.472 | Sub potongan tetap (auto mod switch + penyelarasan skala) |
| `server.sub_balance` | 0.275 | 0.418 | 0.211 | 0.632 | Sub saldo − tagihan (auto mod switch) |
| `server.transact_eval` | 82.234 | 91.037 | 71.776 | 93.823 | seluruh evaluasi Transact (3 enkripsi server, 2 Mult, 2 Sub) tanpa DB dan jaringan |
| `seal.multiply_l3` | 1.088 | 1.561 | 1.184 | 2.669 | SEAL Evaluator.multiply pada level 3 (tanpa relin/rescale) |
| `seal.relinearize_l3` | 7.981 | 10.940 | 8.403 | 12.651 | SEAL relinearize_inplace pada level 3 |
| `seal.rescale_l3` | 1.843 | 3.093 | 1.710 | 2.740 | SEAL rescale_to_next_inplace dari level 3 |
| `seal.mod_switch` | 0.113 | 0.210 | 0.111 | 0.184 | SEAL mod_switch_to_inplace operand (1 − d) ke level 2 |
| `seal.multiply_l2` | 0.821 | 1.101 | 0.787 | 1.157 | SEAL multiply pada level 2 |
| `seal.relinearize_l2` | 4.871 | 6.826 | 4.784 | 7.923 | SEAL relinearize_inplace pada level 2 |
| `seal.rescale_l2` | 1.358 | 2.593 | 1.242 | 2.121 | SEAL rescale_to_next_inplace dari level 2 |
| `e2e.topup` | 106.359 | 131.356 | 127.544 | 150.371 | enkripsi klien → POST /topup (HTTP + SQLite) → dekripsi saldo |
| `e2e.transact` | 209.634 | 295.466 | 258.552 | 343.646 | enkripsi kuantitas + metadata → POST /transact (HTTP + SQLite) → dekripsi tagihan dan saldo |
| `e2e.topup_app` | 220.493 | 263.499 | 238.599 | 309.413 | StoreClient.topup: + GET /balance dan dekripsi untuk cek batas, fingerprint saldo |
| `e2e.transact_app` | 284.995 | 421.065 | 420.146 | 529.831 | StoreClient.transact: + GET /catalog, GET /balance, cek batas, fingerprint saldo |

## Ukuran artefak

| Artefak | balanced biner (B) | balanced Base64 (B) | compact biner (B) | compact Base64 (B) |
| --- | ---: | ---: | ---: | ---: |
| parameter (konteks tanpa kunci) | 101 (0.1 KiB) | 136 (0.13 KiB) | 102 (0.1 KiB) | 136 (0.13 KiB) |
| public key (pk) | 510,413 (498.45 KiB) | 680,552 (664.6 KiB) | 505,410 (493.56 KiB) | 673,880 (658.09 KiB) |
| relinearization key (rk) | 2,050,800 (2002.73 KiB) | 2,734,400 (2670.31 KiB) | 2,031,957 (1984.33 KiB) | 2,709,276 (2645.78 KiB) |
| secret key (sk) | 254,489 (248.52 KiB) | 339,320 (331.37 KiB) | 251,833 (245.93 KiB) | 335,780 (327.91 KiB) |
| pk (SEAL save) | 510,407 (498.44 KiB) | 680,544 (664.59 KiB) | 505,404 (493.56 KiB) | 673,872 (658.08 KiB) |
| rk (SEAL save) | 2,050,794 (2002.73 KiB) | 2,734,392 (2670.3 KiB) | 2,031,951 (1984.33 KiB) | 2,709,268 (2645.77 KiB) |
| sk (SEAL save) | 254,481 (248.52 KiB) | 339,308 (331.36 KiB) | 251,825 (245.92 KiB) | 335,768 (327.9 KiB) |
| konteks publik (parameter + pk + rk), dikirim saat Activate | 2,561,714 (2501.67 KiB) | 3,415,620 (3335.57 KiB) | 2,536,866 (2477.41 KiB) | 3,382,488 (3303.21 KiB) |
| konteks privat lokal (parameter + pk + sk) | 764,479 (746.56 KiB) | 1,019,308 (995.42 KiB) | 757,010 (739.27 KiB) | 1,009,348 (985.69 KiB) |
| berkas ekspor if4020-keys.json | 4,435,077 (4331.13 KiB) | 4,435,077 (4331.13 KiB) | 4,391,983 (4289.05 KiB) | 4,391,983 (4289.05 KiB) |
| ciphertext nominal / kuantitas (1 slot, level 3) | 379,613 (370.72 KiB) | 506,152 (494.29 KiB) | 375,048 (366.26 KiB) | 500,064 (488.34 KiB) |
| ciphertext metadata (3 slot, level 3) | 379,743 (370.84 KiB) | 506,324 (494.46 KiB) | 375,004 (366.21 KiB) | 500,008 (488.29 KiB) |
| ciphertext saldo awal Enc(0) (level 3) | 379,792 (370.89 KiB) | 506,392 (494.52 KiB) | 374,443 (365.67 KiB) | 499,260 (487.56 KiB) |
| ciphertext saldo setelah Topup (level 3) | 379,858 (370.96 KiB) | 506,480 (494.61 KiB) | 374,839 (366.05 KiB) | 499,788 (488.07 KiB) |
| ciphertext total tagihan (level 1) | 180,259 (176.03 KiB) | 240,348 (234.71 KiB) | 180,257 (176.03 KiB) | 240,344 (234.71 KiB) |
| ciphertext saldo setelah Transact (level 1) | 180,169 (175.95 KiB) | 240,228 (234.6 KiB) | 180,306 (176.08 KiB) | 240,408 (234.77 KiB) |
