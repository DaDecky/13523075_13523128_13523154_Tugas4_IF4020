# Hasil benchmark SIMD batching (8 tagihan)

Lingkungan: AMD Ryzen 7 5800H with Radeon Graphics (16 CPU logis, 38.53 GiB), Linux-7.2.15-1-omarchy-x86_64-with-glibc2.44, Python 3.13.15, TenSEAL 0.3.18, 1 thread. Pemanasan 5x, diukur 30x, `time.perf_counter_ns` (monotonik), P95 = nearest-rank.

Evaluasi server diukur tanpa enkripsi klien, serialisasi, jaringan, dan basis data. End-to-end mencakup enkripsi klien, HTTP ke proses server terpisah (`POST /batch-transact` vs 8× `POST /transact`), dan dekripsi.

| Profil | Evaluasi batch median / P95 (ms) | Evaluasi scalar 8× median / P95 (ms) | E2E HTTP batch median / P95 (ms) | E2E HTTP scalar 8× median / P95 (ms) | Ukuran total biner batch / scalar (B) | Ukuran total Base64 batch / scalar (B) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| balanced | 32.817 / 40.702 | 261.380 / 305.444 | 79.772 / 88.952 | 964.177 / 1035.150 | 180,254 / 1,442,038 | 240,340 / 1,922,728 |
| compact | 33.083 / 39.331 | 259.190 / 315.984 | 83.330 / 110.842 | 1057.524 / 1189.186 | 180,314 / 1,442,042 | 240,420 / 1,922,734 |

## Verifikasi per slot (batch 2 dan 8 tagihan)

| Profil | Batch | Slot | Produk | Kuantitas | Diskon | Acuan | Dekripsi mentah | Galat abs | Batas | Status |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| balanced | 2 | 0 | 1 | 2 | 0 | 50000 | 50000.040206 | 4.021e-02 | 5.010e-01 | LULUS |
| balanced | 2 | 1 | 2 | 4 | 1 | 27000.0 | 27000.021704 | 2.170e-02 | 2.710e-01 | LULUS |
| balanced | 8 | 0 | 1 | 2 | 0 | 50000 | 50000.040231 | 4.023e-02 | 5.010e-01 | LULUS |
| balanced | 8 | 1 | 2 | 4 | 1 | 27000.0 | 27000.021674 | 2.167e-02 | 2.710e-01 | LULUS |
| balanced | 8 | 2 | 3 | 3 | 2 | 31000 | 31000.029121 | 2.912e-02 | 3.110e-01 | LULUS |
| balanced | 8 | 3 | 1 | 2.5 | 3 | 51125.000 | 51125.042766 | 4.277e-02 | 5.123e-01 | LULUS |
| balanced | 8 | 4 | 2 | 10 | 3 | 61750.00 | 61750.051267 | 5.127e-02 | 6.185e-01 | LULUS |
| balanced | 8 | 5 | 3 | 3 | 0 | 36000 | 36000.028978 | 2.898e-02 | 3.610e-01 | LULUS |
| balanced | 8 | 6 | 1 | 1 | 1 | 22500.0 | 22500.018088 | 1.809e-02 | 2.260e-01 | LULUS |
| balanced | 8 | 7 | 2 | 4 | 2 | 25000 | 25000.024143 | 2.414e-02 | 2.510e-01 | LULUS |
| compact | 2 | 0 | 1 | 2 | 0 | 50000 | 50000.190053 | 1.901e-01 | 5.010e-01 | LULUS |
| compact | 2 | 1 | 2 | 4 | 1 | 27000.0 | 27000.102908 | 1.029e-01 | 2.710e-01 | LULUS |
| compact | 8 | 0 | 1 | 2 | 0 | 50000 | 50000.190204 | 1.902e-01 | 5.010e-01 | LULUS |
| compact | 8 | 1 | 2 | 4 | 1 | 27000.0 | 27000.102834 | 1.028e-01 | 2.710e-01 | LULUS |
| compact | 8 | 2 | 3 | 3 | 2 | 31000 | 31000.137164 | 1.372e-01 | 3.110e-01 | LULUS |
| compact | 8 | 3 | 1 | 2.5 | 3 | 51125.000 | 51125.202441 | 2.024e-01 | 5.123e-01 | LULUS |
| compact | 8 | 4 | 2 | 10 | 3 | 61750.00 | 61750.243125 | 2.431e-01 | 6.185e-01 | LULUS |
| compact | 8 | 5 | 3 | 3 | 0 | 36000 | 36000.137088 | 1.371e-01 | 3.610e-01 | LULUS |
| compact | 8 | 6 | 1 | 1 | 1 | 22500.0 | 22500.086029 | 8.603e-02 | 2.260e-01 | LULUS |
| compact | 8 | 7 | 2 | 4 | 2 | 25000 | 25000.114440 | 1.144e-01 | 2.510e-01 | LULUS |
