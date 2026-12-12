#!/usr/bin/env bash
# ============================================================
#  NEXUSTUNELL SC — AUTO-FIX MODE SNI
#  Aktifin SSH SNI (ala Potato, versi BERSIH tanpa rootkit)
#  di SC NEXUSTUNELL v8.x yang sudah terinstall.
#
#  Fitur:
#   - SNI bebas (domain apa pun lolos, cert Cloudflare)
#   - Domain sendiri -> cert Let's Encrypt valid
#   - Raw SSH di port 443/8080 (SSH+SSL+WS satu port)
#   - SSH WS via TLS SNI bebas -> 101 + dropbear
#   - vmess/vless/trojan (ws + httpupgrade + grpc) tetap jalan
#   - 10 port Cloudflare: 443 80 8080 8443 8880 2202 2052 2053 2082 2083
#   - Idempotent: box sudah mode SNI -> verifikasi saja
#   - Backup + auto-rollback kalau validasi gagal
#
#  Pakai  : bash snifix.sh            (fix / verifikasi)
#           bash snifix.sh --force    (re-deploy walau sudah SNI)
#           bash snifix.sh --restore  (balikin ke kondisi sebelum fix)
#  Repo   : github.com/nexusdevbot/snifix
# ============================================================
set -u

C_G='\033[1;32m'; C_Y='\033[1;33m'; C_R='\033[1;31m'; C_C='\033[1;36m'; C_0='\033[0m'
ok()   { printf "  ${C_G}[OK]${C_0} %s\n" "$*"; }
err()  { printf "  ${C_R}[GAGAL]${C_0} %s\n" "$*"; }
step() { printf "\n${C_C}== %s ==${C_0}\n" "$*"; }
die()  { err "$@"; exit 1; }

FORCE=0; RESTORE=0
for a in "$@"; do
  case "$a" in
    --force)   FORCE=1 ;;
    --restore) RESTORE=1 ;;
    *) die "Argumen tidak dikenal: $a" ;;
  esac
done

PASS=0; FAIL=0
t() { # t <nama> <hasil> <pola>
  if echo "$2" | grep -q "$3"; then ok "$1"; PASS=$((PASS+1));
  else err "$1 => $(echo "$2" | head -1)"; FAIL=$((FAIL+1)); fi
}
VH_FILES=""; VH_NAMES=""   # vhost tambahan (deteksi step 2; verify-only sengaja kosong)
get_cert() { # $1 = SNI -> subject cert (retry 3x, haproxy baru restart bisa lambat)
  local i R
  for i in 1 2 3; do
    R=$(timeout 6 openssl s_client -connect 127.0.0.1:443 -servername "$1" </dev/null 2>/dev/null | openssl x509 -noout -subject 2>/dev/null)
    [ -n "$R" ] && { echo "$R"; return; }
    sleep 1
  done
  echo ""
}
run_tests() {
  step "Tes koneksi (loopback)"
  local R
  R=$(get_cert sni-asal-asalan.com)
  t "SNI bebas   -> cert Cloudflare" "$R" "CN *= *Cloudflare"
  R=$(get_cert "$DOMAIN")
  t "SNI $DOMAIN -> cert domain" "$R" "$DOMAIN"
  # anti-pengurangan-fitur: semua SNI di crt-list harus dapat cert domain, BUKAN fallback
  local SNIS_TO_TEST sni
  SNIS_TO_TEST=$(awk '$1 ~ /\.pem$/ && $1 !~ /sni-fallback/ { for(i=2;i<=NF;i++) print $i }' /etc/nexusdev/ssl/crt-list.txt 2>/dev/null | grep -v '^\*' | sort -u)
  for sni in $SNIS_TO_TEST; do
    [ "$sni" = "$DOMAIN" ] && continue
    R=$(get_cert "$sni")
    if echo "$R" | grep -qE "CN *= *Cloudflare"; then
      err "SNI $sni jatuh ke cert fallback (fitur berkurang!)"; FAIL=$((FAIL+1))
    else
      ok "SNI $sni -> cert domain"; PASS=$((PASS+1))
    fi
  done
  local vh
  for vh in $VH_NAMES; do
    R=$(timeout 8 curl -sk -H "Host: $vh" https://127.0.0.1/ -o /dev/null -w '%{http_code}' 2>/dev/null)
    t "Vhost $vh tetap merespons" "$R" "^[12345]"
  done
  R=$(timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/443; head -c 16 <&3' 2>/dev/null)
  t "Raw SSH di 443" "$R" "SSH-2.0"
  R=$(timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080; head -c 16 <&3' 2>/dev/null)
  t "Raw SSH di 8080" "$R" "SSH-2.0"
  R=$(python3 - <<'PYT' 2>/dev/null
import socket, ssl, time
ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
s = socket.create_connection(('127.0.0.1',443),timeout=8)
w = ctx.wrap_socket(s, server_hostname='tes-sni-bebas.com')
w.sendall(b'GET /ssh HTTP/1.1\r\nHost: tes\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n')
w.settimeout(4)
buf = b''
try:
    while b'SSH-' not in buf and len(buf) < 4096:
        d = w.recv(1024)
        if not d: break
        buf += d
except Exception:
    pass
print(buf.decode('latin1').replace('\x00',''))
PYT
)
  t "WS SSH via TLS SNI bebas -> 101" "$R" "101 Switching Protocols"
  t "WS SSH -> banner dropbear" "$R" "SSH-2.0"
  R=$(python3 - <<'PYT' 2>/dev/null
import socket, time
s = socket.create_connection(('127.0.0.1',8080),timeout=8)
s.sendall(b'GET /ssh HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n')
s.settimeout(4)
buf = b''
try:
    while b'SSH-' not in buf and len(buf) < 4096:
        d = s.recv(1024)
        if not d: break
        buf += d
except Exception:
    pass
print(buf.decode('latin1').replace('\x00',''))
PYT
)
  t "WS SSH plain :8080 -> 101" "$R" "101 Switching Protocols"
  R=$(timeout 6 curl -s http://127.0.0.1:80/tes-snifix 2>/dev/null)
  t "HTTP plain :80 -> OK page" "$R" "Server OK"
  R=$(timeout 6 curl -sk --http1.1 "https://127.0.0.1/api" -o /dev/null -w "%{http_code}" 2>/dev/null)
  t "API via TLS http/1.1 = 200" "$R" "200"
  R=$(timeout 6 curl -sk "https://127.0.0.1/api" -o /dev/null -w "%{http_code}" 2>/dev/null)
  t "API via TLS h2 = 200" "$R" "200"
}

printf "${C_G}\n"; echo "  ╔══════════════════════════════════════════╗"
echo "  ║   NEXUSTUNELL AUTO-FIX — MODE SNI        ║"
echo "  ║   github.com/nexusdevbot/snifix          ║"
echo "  ╚══════════════════════════════════════════╝"
printf "${C_0}\n"

[ "$(id -u)" = 0 ] || die "Jalanin sebagai root."

# ============================================================
step "1/8 Deteksi lingkungan"
# ============================================================
[ -d /etc/nexusdev ] || die "Box ini bukan NEXUSTUNELL SC (tidak ada /etc/nexusdev)."
command -v nginx  >/dev/null || die "nginx tidak ditemukan."
command -v python3 >/dev/null || die "python3 tidak ditemukan."

# ---- guard: hanya SC NEXUSTUNELL standar yang didukung ----
[ -f /usr/local/bin/nexus-ws ] || die "nexus-ws tidak ada — varian SC ini belum didukung (panel/API custom?). TIDAK ADA perubahan."
[ -d /usr/local/etc/xray ] || command -v xray >/dev/null 2>&1 || die "xray tidak ditemukan — dibatalkan, TIDAK ADA perubahan."
ss -H -tlnp 2>/dev/null | grep -q dropbear || die "dropbear tidak listen — dibatalkan, TIDAK ADA perubahan."

NGX_CONF=/etc/nginx/conf.d/nexus.conf
NGX_WS=/etc/nginx/nexus_ws
[ -f "$NGX_CONF" ] || die "Config nginx SC tidak ditemukan: $NGX_CONF"

DOMAIN=$(cat /etc/nexusdev/domain 2>/dev/null | tr -d '[:space:]')
[ -n "$DOMAIN" ] || DOMAIN=$(hostname -f 2>/dev/null || hostname)
ok "Domain SC    : $DOMAIN"
ok "OS           : $(. /etc/os-release; echo "$PRETTY_NAME")"

# ---- dropbear (SSH tunneling) & sshd ----
DROPBEAR_PORT=$(ss -H -tlnp 2>/dev/null | grep dropbear | grep -oE '127\.0\.0\.1:[0-9]+|0\.0\.0\.0:[0-9]+|\*:[0-9]+|\[::\]:*[0-9]+' | grep -oE '[0-9]+$' | sort -n | grep -qx 109 && echo 109)
[ -n "$DROPBEAR_PORT" ] || DROPBEAR_PORT=$(ss -H -tlnp 2>/dev/null | grep dropbear | grep -oE ':[0-9]+' | tr -d ':' | grep -v '^143$' | sort -n | head -1)
[ -n "$DROPBEAR_PORT" ] || { DROPBEAR_PORT=109; printf "  ${C_Y}[!]${C_0} dropbear tidak terdeteksi, pakai default 109\n"; }
SSHD_PORT=$(ss -H -tlnp 2>/dev/null | grep sshd | grep -oE ':[0-9]+' | tr -d ':' | sort -n | head -1)
[ -n "$SSHD_PORT" ] || SSHD_PORT=22
ok "Dropbear     : $DROPBEAR_PORT   (raw SSH di 443/8080)"
ok "sshd backup  : $SSHD_PORT"

# ---- state saat ini ----
SNI_ACTIVE=0
systemctl is-active --quiet nexus-sni 2>/dev/null \
  && [ -f /etc/nexusdev/haproxy.conf ] \
  && grep -q "127.0.0.1:9443" "$NGX_CONF" 2>/dev/null \
  && SNI_ACTIVE=1

if [ "$RESTORE" = 1 ]; then
  # ============================================================
  step "RESTORE — kembalikan kondisi sebelum mode SNI"
  # ============================================================
  BK=$(ls -dt /root/snifix-backup-* 2>/dev/null | head -1)
  [ -n "$BK" ] || die "Tidak ada backup /root/snifix-backup-*"
  ok "Backup: $BK"
  [ -f "$BK/nexus.conf" ]  && cp "$BK/nexus.conf"  "$NGX_CONF"  && ok "nexus.conf dipulihkan"
  [ -f "$BK/nexus_ws" ]    && cp "$BK/nexus_ws"    "$NGX_WS"    && ok "nexus_ws dipulihkan"
  if grep -q "listen .*:443 ssl\|listen 443 ssl" "$NGX_CONF" 2>/dev/null; then
    # config lama = legacy (nginx pegang 443) -> matiin haproxy dulu
    systemctl disable --now nexus-sni 2>/dev/null
    ok "nexus-sni dimatikan"
  fi
  nginx -t 2>/dev/null || die "nginx -t gagal setelah restore — cek manual!"
  systemctl reload nginx && ok "nginx direload"
  echo
  printf "  ${C_G}RESTORE SELESAI.${C_0} Kondisi SC kembali seperti sebelum fix.\n"
  exit 0
fi

if [ "$SNI_ACTIVE" = 1 ] && [ "$FORCE" = 0 ]; then
  # ============================================================
  step "Box SUDAH mode SNI — verifikasi saja (pakai --force utk re-deploy)"
  # ============================================================
  ok "nexus-sni aktif, config backend terpasang"
  run_tests
  step "Hasil"
  if [ "$FAIL" = 0 ]; then
    printf "\n${C_G}  MODE SNI AKTIF & SEHAT — $PASS/$((PASS+FAIL)) tes lulus.${C_0}\n\n"
    exit 0
  else
    printf "\n${C_R}  $PASS tes lulus, $FAIL GAGAL.${C_0} Cek: journalctl -u nexus-sni -u nginx --no-pager -n 50\n"
    printf "  Coba perbaiki: bash snifix.sh --force\n"
    exit 1
  fi
else
  if [ "$SNI_ACTIVE" = 1 ]; then
    step "1/8 Mode SNI sudah aktif — --force: re-deploy"
  else
    step "1/8 SC masih mode LAMA (nginx pegang 443) — siap di-fix"
  fi
fi

# ---- pulihkan kondisi SETENGAH-JADI (deploy sebelumnya gagal) ----
if grep -q "127.0.0.1:9443" "$NGX_CONF" 2>/dev/null && [ "$SNI_ACTIVE" = 0 ]; then
  printf "  ${C_Y}[!]${C_0} Config backend tapi nexus-sni mati -> pulihkan config legacy dulu\n"
  LEGACY=""
  for C in $(ls -r /etc/nginx/conf.d/nexus.conf.bak-* 2>/dev/null) $(ls -rt /root/snifix-backup-*/nexus.conf 2>/dev/null); do
    if grep -q "listen 443" "$C" 2>/dev/null && ! grep -q "client_ip" "$C" 2>/dev/null; then LEGACY="$C"; break; fi
  done
  [ -n "$LEGACY" ] || die "Config legacy bersih tidak ditemukan. Restore manual: cp /etc/nginx/conf.d/nexus.conf.bak-841 $NGX_CONF"
  cp "$LEGACY" "$NGX_CONF"
  cat > "$NGX_WS" <<'EOWS'
proxy_http_version 1.1;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $up;
proxy_set_header Host $host; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $remote_addr; proxy_read_timeout 7d; proxy_send_timeout 7d; proxy_buffering off;
EOWS
  nginx -t >/dev/null 2>&1 && systemctl reload nginx
  ok "Config legacy dipulihkan dari $LEGACY"
fi

# ============================================================
step "2/8 Baca path & port xray dari config nginx lama"
# ============================================================
PARSE_SRC="$NGX_CONF"
[ -f /etc/nginx/conf.d/nexus.conf.sni ] && [ "$SNI_ACTIVE" = 1 ] && PARSE_SRC=/etc/nginx/conf.d/nexus.conf
LOC_DATA=$(python3 - "$PARSE_SRC" <<'PYEOF'
import re, sys
try:
    src = open(sys.argv[1]).read()
except Exception:
    src = ""
ws, grpc, api = [], [], []
seen_ws, seen_grpc, seen_api = set(), set(), set()
sshws = None
for line in src.splitlines():
    line = line.strip()
    m = re.match(r'location\s+(=|~\*|~|\^~)?\s*(\S+)\s*\{(.*)$', line)
    if not m:
        continue
    mod, path, body = m.groups()
    mod = mod or ''
    if path == '/':
        # port SSH-WS = proxy_pass TERAKHIR di location / yang include nexus_ws
        # (block 9443 punya if->API + proxy_pass sshws; block 9444 tanpa nexus_ws di-skip)
        if 'include /etc/nginx/nexus_ws' in body:
            ports = re.findall(r'proxy_pass\s+http://127\.0\.0\.1:(\d+)', body)
            if ports:
                sshws = ports[-1]
        continue
    if 'include /etc/nginx/nexus_ws' in body:
        mp = re.search(r'proxy_pass\s+http://127\.0\.0\.1:(\d+)', body)
        if mp and (mod, path) not in seen_ws:
            seen_ws.add((mod, path))
            ws.append((mod, path, mp.group(1)))
    elif 'grpc_pass' in body:
        mg = re.search(r'grpc_pass\s+grpc://127\.0\.0\.1:(\d+)', body)
        if mg and (mod, path) not in seen_grpc:
            seen_grpc.add((mod, path))
            grpc.append((mod, path, mg.group(1)))
    else:
        mp = re.search(r'proxy_pass\s+http://127\.0\.0\.1:(\d+)', body)
        if mp and (mod, path) not in seen_api:
            seen_api.add((mod, path))
            api.append((mod, path, mp.group(1)))
if sshws is None:
    sshws = "10015"
print("WS " + " ".join("%s|%s|%s" % x for x in ws))
print("GRPC " + " ".join("%s|%s|%s" % x for x in grpc))
print("API " + " ".join("%s|%s|%s" % x for x in api))
print("SSHWS " + sshws)
PYEOF
)
WS_LOCS=$(echo "$LOC_DATA" | grep '^WS ' | cut -d' ' -f2-)
GRPC_LOCS=$(echo "$LOC_DATA" | grep '^GRPC ' | cut -d' ' -f2-)
API_LOCS=$(echo "$LOC_DATA" | grep '^API ' | cut -d' ' -f2-)
SSHWS_PORT=$(echo "$LOC_DATA" | grep '^SSHWS ' | awk '{print $2}')
[ -n "$SSHWS_PORT" ] || SSHWS_PORT=10015

# fallback template kalau parse kosong
if [ -z "$WS_LOCS" ]; then
  printf "  ${C_Y}[!]${C_0} Parse config lama kosong -> pakai template standar v8.x\n"
  WS_LOCS="=|/vmess|10001 =|/vless|10002 =|/trojan-ws|10003 =|/vmess-hu|10021 =|/vless-hu|10022 =|/trojan-hu|10023"
  API_LOCS="^~|/api|10020 =|/doc|10020 ^~|/doc/|10020 =|/stat|10020 ^~|/akun/|10020"
  GRPC_LOCS="^~|/vmess-grpc|10011 ^~|/vless-grpc|10012 ^~|/trojan-grpc|10013"
fi
ok "SSH-WS   : :$SSHWS_PORT (path /)"
ok "WS       : $(echo $WS_LOCS | tr ' ' ',' )"
ok "HTTP-UPG : tercakup di WS locations"
ok "GRPC     : $(echo $GRPC_LOCS | tr ' ' ',')"
ok "API      : $(echo $API_LOCS | tr ' ' ',')"

# ---- vhost tambahan yang ikut listen 80/443 (misal hcapi.conf) ----
VH_FILES=""; VH_NAMES=""
for F in /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/*; do
  [ -f "$F" ] || continue
  [ "$F" = "$NGX_CONF" ] && continue
  case "$F" in *.bak*|*.pre-*|*.sni) continue;; esac
  grep -qE '^[[:space:]]*listen[[:space:]]+(80|443)[; ]' "$F" 2>/dev/null || continue
  VH_FILES="$VH_FILES $F"
  VH_NAMES="$VH_NAMES $(grep -h 'server_name' "$F" | sed 's/server_name//; s/;//' | tr ' ' '\n' | grep -vE '^$|^_' | sort -u | tr '\n' ' ')"
done
VH_FILES=$(echo $VH_FILES)
VH_NAMES=$(echo $VH_NAMES | tr ' ' '\n' | grep -v '^$' | sort -u | tr '\n' ' ')
[ -n "$VH_FILES" ] && ok "Vhost lain :$VH_FILES (ikut dikonversi; SNI: $VH_NAMES)"

# ============================================================
step "3/8 Backup & siapkan direktori"
# ============================================================
TS=$(date +%Y%m%d-%H%M%S)
BK="/root/snifix-backup-$TS"
mkdir -p "$BK" /etc/nexusdev/haproxy
[ -f "$NGX_CONF" ] && cp "$NGX_CONF" "$BK/nexus.conf"
[ -f "$NGX_WS" ]   && cp "$NGX_WS"   "$BK/nexus_ws"
[ -f /etc/nexusdev/haproxy.conf ] && cp /etc/nexusdev/haproxy.conf "$BK/haproxy.conf"
[ -f /etc/nexusdev/ssl/crt-list.txt ] && cp /etc/nexusdev/ssl/crt-list.txt "$BK/crt-list.txt"
for F in $VH_FILES; do cp "$F" "$BK/vhost-$(basename "$F")"; done
ok "Backup: $BK"

# ============================================================
step "4/8 Sertifikat (fake Cloudflare + domain sendiri)"
# ============================================================
SSL=/etc/nexusdev/ssl
if [ ! -f "$SSL/sni-fallback.pem" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -subj "/CN=Cloudflare" \
    -addext "subjectAltName=DNS:cloudflare.com,DNS:*.cloudflare.com,DNS:*.cfargotunnel.com" \
    -keyout "$SSL/sni-fallback.key" -out "$SSL/sni-fallback.crt" >/dev/null 2>&1 \
    || die "Gagal bikin sertifikat fake Cloudflare."
  cat "$SSL/sni-fallback.crt" "$SSL/sni-fallback.key" > "$SSL/sni-fallback.pem"
  ok "Fake Cloudflare cert dibuat (SNI bebas)"
else
  ok "Fake Cloudflare cert sudah ada"
fi

LE_OK=0
if [ -f "$SSL/fullchain.pem" ] && [ -f "$SSL/key.pem" ]; then
  if openssl x509 -in "$SSL/fullchain.pem" -noout -checkend 259200 >/dev/null 2>&1; then
    cat "$SSL/fullchain.pem" "$SSL/key.pem" > "$SSL/haproxy-server.pem"
    LE_OK=1
    ok "Cert Let's Encrypt valid: $DOMAIN"
  fi
fi
if [ "$LE_OK" = 0 ]; then
  printf "  ${C_Y}[!]${C_0} Cert LE tidak ada/kedaluwarsa -> self-signed utk $DOMAIN\n"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -subj "/CN=$DOMAIN" -keyout "$SSL/sni-selfsigned.key" -out "$SSL/sni-selfsigned.crt" >/dev/null 2>&1
  cat "$SSL/sni-selfsigned.crt" "$SSL/sni-selfsigned.key" > "$SSL/haproxy-server.pem"
fi

# SNI tambahan: server_name config lama + SNI crt-list lama + SEMUA backup conf + domain slowdns
EXTRA_SNIS=$(grep -h "server_name" "$BK/nexus.conf" 2>/dev/null | sed 's/server_name//; s/;//' | tr ' ' '\n' | grep -vE '^$|^_' | sort -u | tr '\n' ' ')
# PERTAHANKAN SNI dari crt-list lama — re-deploy TIDAK BOLEH menghilangkan domain yang sudah jalan
OLD_SNIS=$(awk '$1 ~ /\.pem$/ && $1 !~ /sni-fallback/ { for(i=2;i<=NF;i++) print $i }' "$SSL/crt-list.txt" 2>/dev/null | sort -u | tr '\n' ' ')
# sumber cadangan: semua backup conf nginx (config asli SC mungkin cuma ada di backup paling tua)
BK_SNIS=$(cat /root/nexus-sni-backup-*/nexus.conf /root/snifix-backup-*/nexus.conf 2>/dev/null | grep -h "server_name" | sed 's/server_name//; s/;//' | tr ' ' '\n' | grep -vE '^$|^_' | sort -u | tr '\n' ' ')
NSDOM=$(cat /etc/nexusdev/slowdns/ns 2>/dev/null | awk '{print $1}' | head -1)
EXTRA_SNIS=$(echo "$EXTRA_SNIS $OLD_SNIS $BK_SNIS $NSDOM $VH_NAMES" | tr ' ' '\n' | grep -vE '^$|^_' | grep -vxF "$DOMAIN" | sort -u | tr '\n' ' ')

cat > "$SSL/crt-list.txt" <<SNIEOF
# Default (SNI bebas / tanpa SNI): fake Cloudflare cert
/etc/nexusdev/ssl/sni-fallback.pem
# Domain sendiri: cert valid
/etc/nexusdev/ssl/haproxy-server.pem $DOMAIN $EXTRA_SNIS
SNIEOF
ok "crt-list: fallback Cloudflare + $DOMAIN ${EXTRA_SNIS}"

# ============================================================
step "5/8 Daftar IP Cloudflare (buat IP asli klien)"
# ============================================================
CF_LIST=$(curl -4 -s --max-time 10 https://www.cloudflare.com/ips-v4 2>/dev/null)
if [ -n "$CF_LIST" ]; then
  ok "Daftar CF diunduh live ($(echo "$CF_LIST" | wc -l) range)"
else
  printf "  ${C_Y}[!]${C_0} Unduh gagal -> pakai daftar bawaan\n"
  CF_LIST=$(base64 -d <<'CFB64' 2>/dev/null | gunzip 2>/dev/null
H4sIAAAAAAAC/21WYZKcKwj8P4dxARV1bpNsvb3/EdKI4Dd5qUqqttUP6abBkVqk9lKl0JfQqwG2VcaG8mIy3Eonw+3gXkT2gfpYaHGiFe5aJnlAboQDs6jt80zMMm1hYEHL6IUO6lyY2KECjtLlfqyjTMmzjjySXXWw0gc+qQGDFTPfaBO8cZ0ermsVGYc6O6wSmcgvau/2X6P3+6tKQnHIw2VokYrJwlu6qyNSIboYV8duc9KZGEEfRbJLzsKisuyGYDZxgFtZevAayLXFAeMyiwVNkS1an06me5HUUd3INDLUtkracq9aLcIOiE/v798UIijpu42Ek+r7ZyZs1N+/+wecTFdAfa/5bVDWS77p5/0DYxw9hazukGzpl4yXECzWeXvTbQZ/sdYCf4Dkl6BAm4VidR4NplvBKWeEfpzbm+t7yhtfo5D7AmxLpagY74ykew3wnd3IkJAFLhGNJBif8NB0qBWya0gLR029N56E4gaRWgbbvx0MVaol/Ncf9/d7mXvbgw/cHMfhmH7r7SdNuYMmqF0vTLfpXzLRcbL2ssJHM/nlAu4QU7Lu4/3KFo3w0MgPyB4e15lWpbwef1mBMvytWvssy+5pXi9Tq+dEELutDp9m2L1VlbCN/301xcd1uaJIxvbRaGgnbdtUWRP3oe33zLZ7x/0jWzrT8bo0yDeNEp3YGEhkobGXwwypH6KH2EFXdsP/qEvOugrSNnOqhFssfmbONueppSNgABFK6Low7JZWx2UNvTbFmWw7IrhUzcLzzHZ62CLM+vSvBR1JYp1qQVydD5PqnUknITllsUa6yYcnI84+2a7F7mSIeYvG6v/v/OZFe0jnVB/cg8z1SfTqQ4+/B9LQbKWkt9vqOSUeDZlK2du0vXHaIt8H1MX+Y/y7HmdBKIaXvR1mj5EFrK7JOvNzK8BuqePMYYNgPIdLxUfjhoC5CagmZ1+Qu2I5WiHax4hCJVfmZTbjtT3v20xFn7fCFVoDI90BHrpu+6LK3M4Mrz7l2E2446PVclggGh7kenvfZq1wPACy/xZ/sxWSsBkpuJikpV9Bu2496TDfT/BsuW3K1Zum7JmXT8W2Osj2HN4mLyaFx6v+etf9Y8UKXt1IuiKAL3iq4G2V7PGWNcP7Ebq8+4op5PPeBuOgBzdUZdXwAlsAkErzdPdOpGo/TvZzcnTb/uLcbzt+50PGkrEbkowvzFTDyoYfJFo/FsYz5h5IWBnTkzJsrGkGh7OyrFnkq9LrDzlDIubKCgAA
CFB64
)
fi
echo "$CF_LIST" | grep -E '^[0-9]+\.' > /etc/nexusdev/haproxy/cf.lst
awk '{print $1" 1;"}' /etc/nexusdev/haproxy/cf.lst > /etc/nginx/cf_ranges
NCF=$(wc -l < /etc/nexusdev/haproxy/cf.lst)
[ "$NCF" -gt 0 ] || die "Daftar CF kosong."
ok "cf.lst: $NCF range -> /etc/nexusdev/haproxy/cf.lst + /etc/nginx/cf_ranges"

# ============================================================
step "6/8 Tulis config HAProxy + nginx backend + systemd"
# ============================================================
# ---- generate locations nginx ----
gen_loc_ws() {
  local out="" mod path port
  for e in $WS_LOCS; do
    IFS='|' read -r mod path port <<< "$e"
    if [ -n "$mod" ]; then
      out+="  location $mod $path { proxy_pass http://127.0.0.1:$port; include /etc/nginx/nexus_ws; }\n"
    else
      out+="  location $path { proxy_pass http://127.0.0.1:$port; include /etc/nginx/nexus_ws; }\n"
    fi
  done
  printf "%b" "$out"
}
gen_loc_grpc() {
  local out="" mod path port
  for e in ${GRPC_LOCS:-}; do
    IFS='|' read -r mod path port <<< "$e"
    if [ -n "$mod" ]; then
      out+="  location $mod $path { grpc_pass grpc://127.0.0.1:$port; include /etc/nginx/nexus_grpc; }\n"
    else
      out+="  location $path { grpc_pass grpc://127.0.0.1:$port; include /etc/nginx/nexus_grpc; }\n"
    fi
  done
  printf "%b" "$out"
}
gen_loc_api() {
  local out="" mod path port
  for e in ${API_LOCS:-}; do
    IFS='|' read -r mod path port <<< "$e"
    if [ -n "$mod" ]; then
      out+="  location $mod $path { proxy_pass http://127.0.0.1:$port; proxy_set_header X-Real-IP \$client_ip; proxy_set_header Host \$host; }\n"
    else
      out+="  location $path { proxy_pass http://127.0.0.1:$port; proxy_set_header X-Real-IP \$client_ip; proxy_set_header Host \$host; }\n"
    fi
  done
  printf "%b" "$out"
}
WS_BLOCK=$(gen_loc_ws)
GRPC_BLOCK=$(gen_loc_grpc)
API_BLOCK=$(gen_loc_api)
API_PORT=$(echo "$API_LOCS" | awk '{print $1}' | cut -d'|' -f3)
[ -n "$API_PORT" ] || API_PORT=10020
ok "API panel : :$API_PORT"

# ---- tulis config nginx secara bertahap (tanpa sed: block multi-baris) ----
{
cat <<'HDR'
# ============================================================
#  NEXUSTUNELL — nginx backend (dibelakang nexus-sni/HAProxy)
#  127.0.0.1:9443 = http/1.1 (ws, httpupgrade, ssh-ws, api, panel)
#  127.0.0.1:9444 = http/2   (grpc, api)  -- h2c dari HAProxy
#  IP klien: proxy_protocol -> real_ip; CF -> CF-Connecting-IP
# ============================================================
geo $cf_edge {
  default 0;
  include /etc/nginx/cf_ranges;
}
map $cf_edge $client_ip {
  0       $remote_addr;
  1       $http_cf_connecting_ip;
}
map $http_upgrade $up { default upgrade; '' close; }

# ---------- http/1.1 dari HAProxy ----------
server {
  listen 127.0.0.1:9443 proxy_protocol default_server;
  server_name _;
  root /var/www/html;
  set_real_ip_from 127.0.0.1;
  real_ip_header proxy_protocol;

  location ^~ /.well-known/acme-challenge/ { root /var/www/html; default_type text/plain; }
HDR
printf '%s\n' "$API_BLOCK"
printf '%s\n' "$WS_BLOCK"
cat <<'MID'
  location = / {
    if ($http_upgrade = "") { proxy_pass http://127.0.0.1:@API_PORT@; }
    proxy_pass http://127.0.0.1:@SSHWS_PORT@; include /etc/nginx/nexus_ws;
  }
  location / {
    default_type text/plain;
    if ($http_upgrade = "") { return 200 "NEXUSTUNELL Server OK\n"; }
    proxy_pass http://127.0.0.1:@SSHWS_PORT@; include /etc/nginx/nexus_ws;
  }
}

# ---------- http/2 (h2c) dari HAProxy: grpc + api ----------
server {
  listen 127.0.0.1:9444 http2 proxy_protocol default_server;
  server_name _;
  root /var/www/html;
  set_real_ip_from 127.0.0.1;
  real_ip_header proxy_protocol;

MID
printf '%s\n' "$API_BLOCK"
printf '%s\n' "$WS_BLOCK"
printf '%s\n' "$GRPC_BLOCK"
cat <<'FTR'
  location = / { proxy_pass http://127.0.0.1:@API_PORT@; }
  location /  { default_type text/plain; return 200 "NEXUSTUNELL Server OK\n"; }
}
FTR
} > "$NGX_CONF.sni"
# substitusi port (single-line, aman utk sed)
sed -i "s|@SSHWS_PORT@|$SSHWS_PORT|g; s|@API_PORT@|$API_PORT|g" "$NGX_CONF.sni"
if grep -qE '@API_BLOCK@|@WS_BLOCK@|@GRPC_BLOCK@|@SSHWS_PORT@|@API_PORT@' "$NGX_CONF.sni"; then
  die "Generate config nginx GAGAL (placeholder tersisa) — dibatalkan, live aman."
fi
ok "nginx backend config -> $NGX_CONF.sni"

cat > "$NGX_WS.sni" <<'WSEOF'
proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $up;
proxy_set_header Host $host; proxy_set_header X-Real-IP $client_ip; proxy_set_header X-Forwarded-For $client_ip; proxy_read_timeout 7d; proxy_send_timeout 7d; proxy_buffering off;
WSEOF
ok "include nexus_ws -> $NGX_WS.sni"

# ---- HAProxy ----
if ! command -v haproxy >/dev/null; then
  printf "  .. memasang haproxy "
  export DEBIAN_FRONTEND=noninteractive
  APTLOG=/tmp/snifix-apt.log
  if ! apt-get -o DPkg::Lock::Timeout=120 install -y -qq haproxy >"$APTLOG" 2>&1; then
    # VPS baru: index apt belum ada -> update dulu lalu ulang
    apt-get update -qq >>"$APTLOG" 2>&1 || true
    if ! apt-get -o DPkg::Lock::Timeout=120 install -y -qq haproxy >>"$APTLOG" 2>&1; then
      echo
      err "apt-get install haproxy gagal (log: $APTLOG):"
      tail -n 4 "$APTLOG" | sed 's/^/      /'
      die "Perbaiki apt di VPS ini (apt-get update manual), lalu jalankan ulang snifix."
    fi
  fi
  echo "OK"
fi
systemctl disable --now haproxy >/dev/null 2>&1
HAPV=$(haproxy -v 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+')
ok "HAProxy $HAPV terpasang (stock service dimatikan)"

cat > /etc/nexusdev/haproxy.conf <<'HAPEOF'
# ============================================================
#  NEXUSTUNELL - SNI Edge Router (HAProxy)  "mode SNI"
#  Ports edge : 80 443 8080 8443 8880 2202 2052 2053 2082 2083
#    - TLS dgn SNI APAPUN   -> terminasi TLS (LE utk domain sendiri,
#                              fake Cloudflare cert utk SNI lain/bebas)
#    - banner "SSH-2.0"     -> dropbear (SSH + SSL satu port yang sama)
#    - koneksi kosong       -> dropbear (banner-first)
#    - plain HTTP           -> nginx :9443
#  Alur TLS: nexus_edge -> abns@nexus-tls (terminasi) ->
#            h2 -> nginx :9444 (grpc) | http/1.1 -> nginx :9443 (ws)
# ============================================================

global
  log stdout format raw local0 warning
  tune.ssl.default-dh-param 2048
  tune.h2.initial-window-size 2147483647
  tune.bufsize 131702
  tune.maxrewrite 32768
  maxconn 50000

defaults
  option redispatch
  option tcpka
  option dontlognull
  timeout client-fin 1s
  timeout server-fin 1s
  timeout connect 15s
  timeout client 24h
  timeout server 24h
  timeout tunnel 24h

frontend nexus_edge
  bind *:80 tfo
  bind *:443 tfo
  bind *:8080 tfo
  bind *:8443 tfo
  bind *:8880 tfo
  bind *:2202 tfo
  bind *:2052 tfo
  bind *:2053 tfo
  bind *:2082 tfo
  bind *:2083 tfo
  tcp-request inspect-delay 500ms
  tcp-request content accept if { req.ssl_hello_type 1 }
  tcp-request content accept if { req.payload(0,4) -m str SSH- }
  tcp-request content accept if { req.payload(0,4) -m str GET  }
  tcp-request content accept if { req.payload(0,4) -m str POST }
  tcp-request content accept if { req.payload(0,4) -m str HEAD }
  tcp-request content accept if { req.payload(0,4) -m str PUT  }
  tcp-request content accept if { req.payload(0,4) -m str OPTI }
  tcp-request content accept if { req.payload(0,4) -m str DELE }
  tcp-request content accept if { req.payload(0,4) -m str PATC }
  tcp-request content accept if { req.payload(0,4) -m str CONN }

  acl is_ssh   payload(0,7) -m bin 5353482d322e30
  acl is_tls   req.ssl_hello_type 1
  acl len_zero req.len 0

  use_backend be_ssh_raw if is_ssh
  use_backend be_tls if is_tls
  use_backend be_ssh_raw if len_zero
  default_backend be_web_http

frontend nexus_tls
  bind abns@nexus-tls accept-proxy ssl crt-list /etc/nexusdev/ssl/crt-list.txt alpn h2,http/1.1
  tcp-request inspect-delay 500ms
  tcp-request content accept if { req.ssl_hello_type 1 }

  acl is_h2 ssl_fc_alpn -i h2

  use_backend be_web_h2 if is_h2
  default_backend be_web_http

backend be_tls
  server tls abns@nexus-tls send-proxy check

backend be_ssh_raw
  mode tcp
  server dropbear 127.0.0.1:@DROPBEAR_PORT@ check
  server sshd 127.0.0.1:@SSHD_PORT@ check backup

backend be_web_http
  # pure tcp - HAProxy 2.6 menolak header Upgrade di mode http;
  # IP klien direwrite nginx (geo CF + map $client_ip)
  server web 127.0.0.1:9443 send-proxy check

backend be_web_h2
  mode http
  acl from_cf src -f /etc/nexusdev/haproxy/cf.lst
  acl cf_ip_hdr req.hdr(CF-Connecting-IP) -m found
  http-request set-header X-Forwarded-For %[req.hdr(CF-Connecting-IP)] if from_cf cf_ip_hdr
  http-request set-header X-Forwarded-For %[src] if !from_cf
  http-request set-header X-Real-IP %[req.hdr(CF-Connecting-IP)] if from_cf cf_ip_hdr
  http-request set-header X-Real-IP %[src] if !from_cf
  http-request del-header CF-Connecting-IP
  server web 127.0.0.1:9444 proto h2 send-proxy check
HAPEOF
sed -i "s|@DROPBEAR_PORT@|$DROPBEAR_PORT|g; s|@SSHD_PORT@|$SSHD_PORT|g" /etc/nexusdev/haproxy.conf
ok "HAProxy config -> /etc/nexusdev/haproxy.conf"

cat > /etc/systemd/system/nexus-sni.service <<'UNITEOF'
[Unit]
Description=NEXUSTUNELL SNI Edge Router (HAProxy)
After=network.target nginx.service
Wants=nginx.service

[Service]
Type=simple
ExecStartPre=/usr/sbin/haproxy -c -f /etc/nexusdev/haproxy.conf
ExecStart=/usr/sbin/haproxy -f /etc/nexusdev/haproxy.conf -p /run/nexus-sni.pid
ExecReload=/usr/sbin/haproxy -c -f /etc/nexusdev/haproxy.conf
KillSignal=SIGUSR1
TimeoutStopSec=5s
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNITEOF
systemctl daemon-reload
ok "Unit systemd nexus-sni siap"

# ============================================================
# ---- konversi vhost tambahan ke backend :9443/:9444 (TLS berakhir di HAProxy) ----
for F in $VH_FILES; do
  python3 - "$F" <<'PYVH'
import re, sys
p = sys.argv[1]
src = open(p).read()
m = re.search(r'server_name\s+([^;]+);', src)
names = m.group(1).strip() if m else '_'
locs = re.findall(r'(\s*location\s[^\n]*\{(?:[^{}]|\{[^{}]*\})*\})', src, re.S)
body = '\n'.join(locs) if locs else '    location / { return 404; }\n'
out = []
for listen in ('listen 127.0.0.1:9443 proxy_protocol;', 'listen 127.0.0.1:9444 http2 proxy_protocol;'):
    out.append('server {\n    ' + listen + '\n    server_name ' + names + ';\n' + body + '\n}\n')
open(p, 'w').write('\n'.join(out))
PYVH
  ok "Vhost $(basename "$F") -> backend 9443/9444 (fitur tetap)"
done

step "7/8 Validasi config"
# ============================================================
haproxy -c -f /etc/nexusdev/haproxy.conf >/dev/null 2>&1 || die "haproxy -c GAGAL — live belum disentuh, tidak ada perubahan."
ok "haproxy -c valid"

# preflight: file lain di sites-enabled yang pegang 80/443?
if ls /etc/nginx/sites-enabled/* >/dev/null 2>&1; then
  for f in /etc/nginx/sites-enabled/*; do
    if grep -qE 'listen[[:space:]]+(80|443)' "$f" 2>/dev/null; then
      if [ "$(basename "$f")" = "default" ]; then
        cp -L "$f" "$BK/default-site" 2>/dev/null
        rm -f "$f"
        ok "sites-enabled/default (port 80) dinonaktifkan + dibackup"
      else
        die "$f juga pegang 80/443 — nonaktifkan manual dulu, batalkan fix (live aman)."
      fi
    fi
  done
fi
ok "Preflight sites-enabled bersih"

# ============================================================
step "8/8 Cutover (swap config -> reload -> start)"
# ============================================================
cp "$NGX_CONF" "$BK/nexus.conf.pre-cutover"
cp "$NGX_WS" "$BK/nexus_ws.pre-cutover" 2>/dev/null || true
cp "$NGX_CONF.sni" "$NGX_CONF"
cp "$NGX_WS.sni" "$NGX_WS"

rollback() {
  err "Cutover gagal — ROLLBACK otomatis"
  cp "$BK/nexus.conf.pre-cutover" "$NGX_CONF"
  cp "$BK/nexus_ws.pre-cutover" "$NGX_WS" 2>/dev/null
  for F in $VH_FILES; do
    [ -f "$BK/vhost-$(basename "$F")" ] && cp "$BK/vhost-$(basename "$F")" "$F"
  done
  nginx -t >/dev/null 2>&1 && systemctl reload nginx
  systemctl disable --now nexus-sni >/dev/null 2>&1
  err "Kondisi dikembalikan ke sebelum fix. Cek log: journalctl -u nexus-sni -u nginx --no-pager -n 50"
  exit 1
}

nginx -t >/dev/null 2>&1 || rollback
systemctl reload nginx || rollback
ok "nginx jadi backend :9443/:9444"

started=0
for i in 1 2 3; do
  systemctl enable nexus-sni >/dev/null 2>&1
  systemctl restart nexus-sni && { started=1; break; }
  sleep 1
done
[ "$started" = 1 ] || rollback
ok "nexus-sni (HAProxy) pegang 10 port edge: 443 80 8080 8443 8880 2202 2052 2053 2082 2083"
sleep 1   # haproxy warmup sebelum tes pertama

rm -f "$NGX_CONF.sni" "$NGX_WS.sni"

# ============================================================
run_tests

# ============================================================
step "Hasil"
# ============================================================
IP=$(curl -4 -s --max-time 8 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')
echo
if [ "$FAIL" = 0 ]; then
  printf "${C_G}  ╔══════════════════════════════════════════╗${C_0}\n"
  printf "${C_G}  ║   MODE SNI AKTIF!  ($PASS tes LULUS)     ║${C_0}\n"
  printf "${C_G}  ╚══════════════════════════════════════════╝${C_0}\n"
  echo
  echo "  Config klien (HTTP Custom / HTTP Injector):"
  echo "   --------------------------------------"
  echo "   IP/Server : $IP"
  echo "   Port      : 443   (alternatif: 8080 8443 8880 2202 2052 2053 2082 2083)"
  echo "   SNI/Host  : BEBAS (domain apa pun, contoh: www.cloudflare.com)"
  echo "   Path      : /ssh"
  echo "   Mode      : SSL + WebSocket + SSH"
  echo "   --------------------------------------"
  echo "   Raw SSH non-SSL : port 443 / 8080 langsung (banner SSH)"
  echo "   Vmess/Vless/Trojan : path & port sama seperti sebelumnya"
  echo
  echo "  Rollback : bash snifix.sh --restore   (backup: $BK)"
  exit 0
else
  printf "${C_R}  $PASS tes lulus, $FAIL GAGAL.${C_0}\n"
  printf "  Deploy menghasilkan tes gagal -> ROLLBACK OTOMATIS (box tidak ditinggal rusak)\n"
  rollback
fi
