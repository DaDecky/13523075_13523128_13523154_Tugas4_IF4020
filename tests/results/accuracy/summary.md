# Akurasi lima rangkaian transaksi

Batas galat saldo: 0.001 + 1e-05 × Σ|nominal topup dan tagihan| sampai langkah itu. Galat relatif tidak terdefinisi saat acuan = 0.

| Profil | Rangkaian | Operasi (topup / beli tanpa diskon / beli diskon) | Maks. galat saldo abs | Maks. galat saldo rel | Maks. galat tagihan abs | Langkah yang beda saat dibulatkan 2 desimal | Status |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| balanced | S1 campuran dasar | 8 (3 / 2 / 3) | 1.415e-01 | 9.69e-06 | 6.036e-02 | 7 | LULUS |
| balanced | S2 nominal desimal | 10 (5 / 2 / 3) | 3.258e-02 | 3.56e-06 | 1.409e-02 | 7 | LULUS |
| balanced | S3 rantai panjang | 16 (2 / 4 / 10) | 3.600e-01 | 6.28e-07 | 6.809e-02 | 15 | LULUS |
| balanced | S4 nominal besar | 6 (2 / 1 / 3) | 5.469e+00 | 9.57e-07 | 2.415e+00 | 5 | LULUS |
| balanced | S5 saldo negatif | 7 (3 / 1 / 3) | 6.059e-02 | 2.28e-05 | 2.012e-02 | 6 | LULUS |
| compact | S1 campuran dasar | 8 (3 / 2 / 3) | 6.716e-01 | 4.60e-05 | 2.862e-01 | 7 | LULUS |
| compact | S2 nominal desimal | 10 (5 / 2 / 3) | 1.545e-01 | 1.69e-05 | 6.688e-02 | 9 | LULUS |
| compact | S3 rantai panjang | 16 (2 / 4 / 10) | 1.709e+00 | 2.98e-06 | 3.248e-01 | 15 | LULUS |
| compact | S4 nominal besar | 6 (2 / 1 / 3) | 2.594e+01 | 4.54e-06 | 1.147e+01 | 5 | LULUS |
| compact | S5 saldo negatif | 7 (3 / 1 / 3) | 2.881e-01 | 1.09e-04 | 9.545e-02 | 6 | GAGAL |
