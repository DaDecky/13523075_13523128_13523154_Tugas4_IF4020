# Hasil benchmark SIMD batching

Lima warmup dan 30 pengukuran memakai delapan pesanan yang sama per profil.

| Profil | Evaluasi batch median/P95 (ms) | Scalar 8x median/P95 (ms) | E2E batch median/P95 (ms) | E2E scalar 8x median/P95 (ms) | Ukuran batch / scalar (B) |
| --- | ---: | ---: | ---: | ---: | ---: |
| balanced | 109.686 / 128.328 | 863.037 / 954.059 | 118.105 / 141.120 | 950.177 / 1028.617 | 180264 / 1442220 |
| compact | 99.368 / 127.495 | 835.193 / 953.474 | 105.696 / 142.743 | 883.779 / 1014.137 | 180255 / 1442090 |
