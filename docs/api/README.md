# API documentation bonus

`index.html` adalah dokumentasi REST API statis (HTML5/CSS3 tanpa dependensi build eksternal). Workflow [`.github/workflows/pages.yml`](../../.github/workflows/pages.yml) menyalin berkas ini ke jalur `api/` pada artefak GitHub Pages (beserta halaman pengalih di root) pada setiap push ke `main` atau melalui workflow dispatch.

URL publik setelah GitHub Pages aktif:

`https://dadecky.github.io/13523075_13523128_13523154_Tugas4_IF4020/api/`

Aktivasi Pages memerlukan repositori berstatus publik (atau paket GitHub yang mendukung private Pages) serta pengaturan `Settings > Pages > Source: GitHub Actions`. Tidak ada secret aplikasi yang diperlukan.
