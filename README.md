# snifix — NEXUSTUNELL SC Auto-Fix Mode SNI

Auto-fix satu command untuk SC NEXUSTUNELL v8.x yang belum support **mode SNI**.
Menambahkan fitur ala "Potato/ANC" tapi **versi bersih** (tanpa rootkit, tanpa binary rename, tanpa ld.so.preload).

## Fitur
- ✅ SNI bebas — domain/SNI apa pun lolos (mis. `www.cloudflare.com`), auto cert Cloudflare
- ✅ Domain sendiri → cert Let's Encrypt valid
- ✅ Raw SSH di port 443 & 8080 (SSH + SSL satu port)
- ✅ SSH WebSocket via TLS dengan SNI bebas → `101` + dropbear
- ✅ vmess / vless / trojan (ws, httpupgrade, grpc) tetap jalan, path & port TIDAK berubah
- ✅ 10 port Cloudflare: `443 80 8080 8443 8880 2202 2052 2053 2082 2083`
- ✅ IP asli klien tetap kebaca (proxy_protocol + CF-Connecting-IP)
- ✅ Idempotent — box yang sudah mode SNI cuma diverifikasi
- ✅ Backup otomatis + validasi config + auto-rollback kalau gagal

## Cara Pakai (1x paste, sebagai root)
```bash
bash <(curl -4 -sSL https://raw.githubusercontent.com/nexusdevbot/snifix/main/snifix.sh)
```

Setelah selesai, config klien HTTP Custom / HTTP Injector:
```
IP/Server : <IP VPS>
Port      : 443   (alternatif: 8080 8443 8880 2202 2052 2053 2082 2083)
SNI/Host  : BEBAS (domain apa pun, contoh: www.cloudflare.com)
Path      : /ssh
Mode      : SSL + WebSocket + SSH
```

## Perintah
| Perintah | Fungsi |
|---|---|
| `bash snifix.sh` | Fix box lama → mode SNI / verifikasi box yang sudah SNI |
| `bash snifix.sh --force` | Re-deploy walau sudah mode SNI |
| `bash snifix.sh --restore` | Rollback ke kondisi sebelum fix |

## Arsitektur
```
Internet ──> nexus-sni (HAProxy, 10 port edge)
              ├─ banner "SSH-2.0" ────────────> dropbear  (SSH/SSL/WS satu port)
              ├─ TLS, SNI apapun ─> terminasi (LE utk domain sendiri, fake CF utk lainnya)
              │      ├─ ALPN h2 ──> nginx :9444 (grpc, api)
              │      └─ http/1.1 ─> nginx :9443 (ws, httpupgrade, ssh-ws, api, panel)
              └─ plain HTTP ──────> nginx :9443
```

Backup tersimpan di `/root/snifix-backup-<timestamp>/`.

## Catatan Teknis
- HAProxy 2.6 (Debian) menolak header `Upgrade` di `mode http` → backend web dibuat **pure TCP** (ala Potato 3.x), rewrite IP klien dipindah ke nginx (`geo $cf_edge` + `map $client_ip`).
- Path & port xray dibaca otomatis dari config nginx lama — customer existing tidak terdampak.
- Watchdog cron SC tidak disentuh.
