# Hasil benchmark SIMD batching (8 tagihan)

Lingkungan: AMD Ryzen 7 5800H with Radeon Graphics (16 CPU logis, 38.53 GiB), Linux-7.2.15-1-omarchy-x86_64-with-glibc2.44, Python 3.13.15, TenSEAL 0.3.18, 1 thread. Pemanasan 5x, diukur 30x, `time.perf_counter_ns` (monotonik), P95 = nearest-rank.

Evaluasi server diukur tanpa enkripsi klien, serialisasi, jaringan, dan basis data. End-to-end mencakup enkripsi klien, HTTP ke proses server terpisah (`POST /batch-transact` vs 8× `POST /transact`), dan dekripsi.

| Profil | Evaluasi batch median / P95 (ms) | Evaluasi scalar 8× median / P95 (ms) | E2E HTTP batch median / P95 (ms) | E2E HTTP scalar 8× median / P95 (ms) | Ukuran total biner batch / scalar (B) | Ukuran total Base64 batch / scalar (B) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| balanced | 32.158 / 41.821 | 254.089 / 278.721 | 80.686 / 95.092 | 1036.983 / 1175.881 | 180,266 / 1,442,115 | 240,356 / 1,922,834 |
| compact | 32.002 / 38.210 | 249.538 / 267.692 | 72.419 / 81.939 | 922.156 / 1017.494 | 180,273 / 1,442,016 | 240,366 / 1,922,696 |
