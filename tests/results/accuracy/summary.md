# Akurasi lima rangkaian transaksi

Batas galat saldo: 0.001 + 1e-05 × Σ|nominal topup dan tagihan| sampai langkah itu. Galat relatif tidak terdefinisi saat acuan = 0.

| Profil | Rangkaian | Operasi (topup / beli tanpa diskon / beli diskon) | Maks. galat saldo abs | Maks. galat saldo rel | Maks. galat tagihan abs | Langkah yang beda saat dibulatkan 2 desimal | Status |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| balanced | S1 campuran dasar | 8 (3 / 2 / 3) | 1.415e-01 | 9.69e-06 | 6.028e-02 | 7 | LULUS |
| balanced | S2 nominal desimal | 10 (5 / 2 / 3) | 3.258e-02 | 3.56e-06 | 1.409e-02 | 7 | LULUS |
| balanced | S3 rantai panjang | 16 (2 / 4 / 10) | 3.601e-01 | 6.28e-07 | 6.816e-02 | 15 | LULUS |
| balanced | S4 nominal besar | 6 (2 / 1 / 3) | 5.467e+00 | 9.57e-07 | 2.413e+00 | 5 | LULUS |
| balanced | S5 saldo negatif | 7 (3 / 1 / 3) | 6.072e-02 | 2.28e-05 | 2.018e-02 | 6 | LULUS |
| compact | S1 campuran dasar | 8 (3 / 2 / 3) | 6.718e-01 | 4.61e-05 | 2.860e-01 | 7 | LULUS |
| compact | S2 nominal desimal | 10 (5 / 2 / 3) | 1.541e-01 | 1.68e-05 | 6.658e-02 | 9 | LULUS |
| compact | S3 rantai panjang | 16 (2 / 4 / 10) | 1.709e+00 | 2.98e-06 | 3.251e-01 | 15 | LULUS |
| compact | S4 nominal besar | 6 (2 / 1 / 3) | 2.595e+01 | 4.54e-06 | 1.148e+01 | 5 | LULUS |
| compact | S5 saldo negatif | 7 (3 / 1 / 3) | 2.874e-01 | 1.08e-04 | 9.531e-02 | 6 | GAGAL |
