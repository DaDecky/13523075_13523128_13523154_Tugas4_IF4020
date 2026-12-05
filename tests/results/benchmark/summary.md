# Hasil benchmark

Lingkungan: AMD Ryzen 7 5800H with Radeon Graphics (16 CPU logis, 38.53 GiB), Linux-7.2.15-1-omarchy-x86_64-with-glibc2.44, Python 3.13.15, TenSEAL 0.3.18, 1 thread. Pemanasan 5x, diukur 30x, time.perf_counter_ns. P95 = nearest-rank (posisi ⌈0,95n⌉ pada data terurut).

## Waktu (ms)

| Metrik | balanced median | balanced P95 | compact median | compact P95 | Cakupan |
| --- | ---: | ---: | ---: | ---: | --- |
| `keygen.total` | 58.513 | 62.352 | 53.312 | 65.026 | generate_public_artifacts: parameter, sk, pk, rk + serialisasi konteks publik dan privat |
| `keygen.context_sk_pk` | 19.231 | 27.224 | 19.396 | 20.689 | ts.context(): parameter SEAL, kunci rahasia, kunci publik |
| `keygen.relin_keys` | 8.282 | 9.177 | 9.259 | 15.279 | generate_relin_keys() |
| `keygen.serialize` | 23.078 | 25.184 | 23.692 | 31.510 | serialisasi konteks publik (pk+rk) dan privat (sk) ke bytes |
| `client.encrypt_scalar` | 4.028 | 4.804 | 5.201 | 6.443 | encode + enkripsi 1 slot (satu pemanggilan ts.ckks_vector) |
| `client.encrypt_metadata` | 4.054 | 4.238 | 5.251 | 6.646 | encode + enkripsi 3 slot metadata |
| `client.serialize_b64` | 2.810 | 3.150 | 3.761 | 4.354 | serialisasi ciphertext + fingerprint + Base64 |
| `client.deserialize_b64` | 3.772 | 4.506 | 5.590 | 7.073 | Base64 decode + cek fingerprint + muat ciphertext |
| `client.decrypt_fresh` | 1.195 | 1.369 | 1.862 | 2.711 | dekripsi + decode ciphertext level awal |
| `client.decrypt_after_transact` | 0.600 | 0.646 | 0.639 | 0.818 | dekripsi + decode ciphertext saldo setelah Transact (level 1) |
| `server.deserialize` | 3.629 | 4.622 | 5.459 | 6.829 | muat ciphertext dari Base64 di server (cek fingerprint + TenSEAL load) |
| `server.topup_add` | 0.144 | 0.275 | 0.322 | 0.652 | Add saldo level awal + nominal |
| `server.topup_add_modswitch` | 0.200 | 0.367 | 0.421 | 1.116 | Add saldo level 1 + nominal level awal (auto mod switch) |
| `server.encrypt_price` | 6.570 | 7.432 | 7.980 | 9.076 | server mengenkripsi harga dengan pk akun |
| `server.encrypt_factor` | 6.634 | 7.584 | 9.258 | 12.207 | server mengenkripsi (1 − d) dengan pk akun |
| `server.encrypt_fixed` | 6.556 | 7.684 | 7.496 | 8.717 | server mengenkripsi potongan tetap dengan pk akun |
| `server.mult1_auto` | 4.667 | 5.488 | 5.015 | 7.983 | Mult harga × kuantitas (TenSEAL: multiply + relinearize + rescale) |
| `server.mult2_auto` | 3.296 | 5.705 | 4.000 | 5.442 | Mult subtotal × (1 − d) (TenSEAL: mod switch operand + multiply + relinearize + rescale) |
| `server.sub_fixed` | 0.182 | 0.332 | 0.232 | 0.502 | Sub potongan tetap (auto mod switch + penyelarasan skala) |
| `server.sub_balance` | 0.136 | 0.230 | 0.245 | 0.445 | Sub saldo − tagihan (auto mod switch) |
| `server.transact_eval` | 27.639 | 33.241 | 28.828 | 33.265 | 3 enkripsi katalog, 2 Mult dan 2 Sub atas ciphertext saldo dan kuantitas yang sudah disiapkan |
| `seal.multiply_l3` | 0.595 | 0.814 | 0.610 | 0.770 | SEAL Evaluator.multiply pada level 3 (tanpa relin/rescale) |
| `seal.relinearize_l3` | 3.220 | 4.468 | 3.143 | 3.517 | SEAL relinearize_inplace pada level 3 |
| `seal.rescale_l3` | 0.731 | 0.928 | 0.762 | 0.853 | SEAL rescale_to_next_inplace dari level 3 |
| `seal.mod_switch` | 0.058 | 0.120 | 0.062 | 0.121 | SEAL mod_switch_to_inplace operand (1 − d) ke level 2 |
| `seal.multiply_l2` | 0.398 | 0.549 | 0.375 | 0.475 | SEAL multiply pada level 2 |
| `seal.relinearize_l2` | 2.097 | 3.018 | 2.040 | 2.337 | SEAL relinearize_inplace pada level 2 |
| `seal.rescale_l2` | 0.552 | 0.901 | 0.547 | 0.770 | SEAL rescale_to_next_inplace dari level 2 |
| `e2e.topup` | 52.299 | 58.391 | 56.458 | 68.183 | enkripsi klien → POST /topup (HTTP + SQLite) → dekripsi saldo |
| `e2e.transact` | 100.518 | 112.477 | 104.263 | 114.917 | enkripsi kuantitas + metadata → POST /transact (HTTP + SQLite) → dekripsi tagihan dan saldo |
| `e2e.topup_app` | 87.463 | 102.783 | 92.517 | 113.814 | StoreClient.topup: + GET /balance dan dekripsi untuk cek batas, fingerprint saldo |
| `e2e.transact_app` | 152.253 | 171.980 | 147.791 | 162.497 | StoreClient.transact: + GET /catalog, GET /balance, cek batas, fingerprint saldo |

## Ukuran artefak

| Artefak | balanced biner (B) | balanced Base64 (B) | compact biner (B) | compact Base64 (B) |
| --- | ---: | ---: | ---: | ---: |
| parameter (konteks tanpa kunci) | 101 (0.1 KiB) | 136 (0.13 KiB) | 102 (0.1 KiB) | 136 (0.13 KiB) |
| public key (pk) | 510,370 (498.41 KiB) | 680,496 (664.55 KiB) | 505,113 (493.27 KiB) | 673,484 (657.7 KiB) |
| relinearization key (rk) | 2,051,525 (2003.44 KiB) | 2,735,368 (2671.26 KiB) | 2,031,145 (1983.54 KiB) | 2,708,196 (2644.72 KiB) |
| secret key (sk) | 254,343 (248.38 KiB) | 339,124 (331.18 KiB) | 251,855 (245.95 KiB) | 335,808 (327.94 KiB) |
| pk (SEAL save) | 510,364 (498.4 KiB) | 680,488 (664.54 KiB) | 505,107 (493.27 KiB) | 673,476 (657.69 KiB) |
| rk (SEAL save) | 2,051,519 (2003.44 KiB) | 2,735,360 (2671.25 KiB) | 2,031,139 (1983.53 KiB) | 2,708,188 (2644.71 KiB) |
| sk (SEAL save) | 254,335 (248.37 KiB) | 339,116 (331.17 KiB) | 251,847 (245.94 KiB) | 335,796 (327.93 KiB) |
| konteks publik (parameter + pk + rk), dikirim saat Activate | 2,562,387 (2502.33 KiB) | 3,416,516 (3336.44 KiB) | 2,536,423 (2476.98 KiB) | 3,381,900 (3302.64 KiB) |
| konteks privat lokal (parameter + pk + sk) | 764,764 (746.84 KiB) | 1,019,688 (995.79 KiB) | 757,298 (739.55 KiB) | 1,009,732 (986.07 KiB) |
| berkas ekspor if4020-keys.json | 4,436,353 (4332.38 KiB) | 4,436,353 (4332.38 KiB) | 4,391,779 (4288.85 KiB) | 4,391,779 (4288.85 KiB) |
| ciphertext nominal / kuantitas (1 slot, level 3) | 379,764 (370.86 KiB) | 506,352 (494.48 KiB) | 374,474 (365.7 KiB) | 499,300 (487.6 KiB) |
| ciphertext metadata (3 slot, level 3) | 380,024 (371.12 KiB) | 506,700 (494.82 KiB) | 374,821 (366.04 KiB) | 499,764 (488.05 KiB) |
| ciphertext saldo awal Enc(0) (level 3) | 379,991 (371.08 KiB) | 506,656 (494.78 KiB) | 374,953 (366.17 KiB) | 499,940 (488.22 KiB) |
| ciphertext saldo setelah Topup (level 3) | 379,754 (370.85 KiB) | 506,340 (494.47 KiB) | 374,930 (366.14 KiB) | 499,908 (488.19 KiB) |
| ciphertext total tagihan (level 1) | 180,286 (176.06 KiB) | 240,384 (234.75 KiB) | 180,343 (176.12 KiB) | 240,460 (234.82 KiB) |
| ciphertext saldo setelah Transact (level 1) | 180,339 (176.11 KiB) | 240,452 (234.82 KiB) | 180,305 (176.08 KiB) | 240,408 (234.77 KiB) |
