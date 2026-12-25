#!/usr/bin/env bash
# =============================================================================
#  Автоустановка VPN на 3x-ui со своим доменом (шаблон для дополнения)
#
#  Использование:
#    bash <(curl -Ls https://raw.githubusercontent.com/USER/REPO/main/install.sh) -d vpn.example.com
#
#  Что делает:
#    3x-ui + сертификат Let's Encrypt на домен, nginx с сайтом-заглушкой,
#    панель и подписка за nginx по секретным путям, VLESS + TLS (+Vision) на 443,
#    ufw (22/80/443), бан подсетей сканеров РКН, запрет серверу ходить в РФ.
#
#  Ключи:
#    -d, --domain ДОМЕН   домен, A-запись которого уже указывает на сервер
#    --reality            VLESS + Reality selfsteal вместо TLS
#    --client ИМЯ         имя первого клиента (по умолчанию: user1)
#    --no-rkn             не банить подсети сканеров РКН
#    --no-ru-block        не запрещать серверу ходить на российские IP/домены
#    --no-upgrade         не обновлять систему (apt upgrade)
#    -y, --yes            не задавать вопросов
#
#  Нужно: чистый Ubuntu 22.04/24.04 или Debian 11/12, root, свободные 80 и 443.
# =============================================================================
set -Eeuo pipefail

# -----------------------------------------------------------------------------
# 0. ПАРСЕРА АРГУМЕНТОВ (здесь можно добавить свои флаги)
# -----------------------------------------------------------------------------
DOMAIN=""; MODE="tls"; CLIENT="user1"; RKN=1; RU_BLOCK=1; UPGRADE=1; ASSUME_YES=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    -d|--domain) DOMAIN="${2:-}"; shift 2 ;;
    --reality) MODE="reality"; shift ;;
    --client) CLIENT="${2:-user1}"; shift 2 ;;
    --no-rkn) RKN=0; shift ;;
    --no-ru-block) RU_BLOCK=0; shift ;;
    --no-upgrade) UPGRADE=0; shift ;;
    -y|--yes) ASSUME_YES=1; shift ;;
    -h|--help)
      sed -n '3,22p' "$0" 2>/dev/null || true
      exit 0
      ;;
    *) echo "Неизвестный параметр: $1"; exit 1 ;;
  esac
done

# -----------------------------------------------------------------------------
# 1. ПЕРЕМЕННЫЕ (здесь можно добавить свои переменные/секреты)
# -----------------------------------------------------------------------------
C_G='\033[1;32m'; C_Y='\033[1;33m'; C_R='\033[1;31m'; C_B='\033[1;36m'; C_0='\033[0m'
STEP=0
step() { STEP=$((STEP + 1)); echo -e "\n${C_B}[$STEP] $*${C_0}"; }
ok()   { echo -e "${C_G}  ✓ $*${C_0}"; }
warn() { echo -e "${C_Y}  ! $*${C_0}"; }
die()  { echo -e "\n${C_R}ОШИБКА: $*${C_0}" >&2; exit 1; }
trap '[[ $BASH_SUBSHELL -eq 0 ]] && echo -e "\n${C_R}Скрипт остановился на строке $LINENO (шаг $STEP).${C_0}" >&2' ERR

export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1
APT_OPTS=(-y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
rnd()  { python3 -c "import secrets,string;print(''.join(secrets.choice(string.ascii_letters+string.digits) for _ in range($1)))"; }
rnd_lower() { python3 -c "import secrets,string;print(''.join(secrets.choice(string.ascii_lowercase+string.digits) for _ in range($1)))"; }

# -----------------------------------------------------------------------------
# 2. ПРОВЕРКИ СИСТЕМЫ
# -----------------------------------------------------------------------------
step "Проверка системы"
[[ $EUID -eq 0 ]] || die "запустите от root (sudo -i)."
. /etc/os-release
case "${ID}:${VERSION_ID}" in
  ubuntu:22.04|ubuntu:24.04|debian:11|debian:12|debian:13) ok "$PRETTY_NAME" ;;
  *) warn "система $PRETTY_NAME не проверялась, продолжаю на свой риск" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) XARCH="amd64" ;;
  aarch64|arm64) XARCH="arm64" ;;
  *) die "архитектура $(uname -m) не поддерживается" ;;
esac
[[ -d /usr/local/x-ui ]] && die "3x-ui уже установлен. Скрипт рассчитан на чистый сервер."
command -v python3 >/dev/null || { apt-get update -q && apt-get install "${APT_OPTS[@]}" python3; }
command -v curl >/dev/null || { apt-get update -q && apt-get install "${APT_OPTS[@]}" curl; }

if [[ -z "$DOMAIN" ]]; then
  [[ -t 0 ]] || die "укажите домен: -d vpn.example.com"
  read -rp "  Домен, A-запись которого указывает на этот сервер: " DOMAIN
fi
DOMAIN="$(echo "$DOMAIN" | tr 'A-Z' 'a-z' | sed 's#^https\?://##; s#/.*##; s/[[:space:]]//g')"
[[ "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$ ]] || die "«$DOMAIN» не похоже на домен."

SERVER_IP="$(curl -4 -fsS --max-time 10 https://api.ipify.org 2>/dev/null || curl -4 -fsS --max-time 10 https://ifconfig.me 2>/dev/null || true)"
[[ -n "$SERVER_IP" ]] || die "не удалось узнать внешний IPv4 сервера."
ok "IP сервера: $SERVER_IP, домен: $DOMAIN, режим: $([[ $MODE == reality ]] && echo 'VLESS + Reality' || echo 'VLESS + TLS + Vision')"

resolve_a() {
  curl -fsS --max-time 10 -H 'accept: application/dns-json' "https://cloudflare-dns.com/dns-query?name=$1&type=A" 2>/dev/null |
    python3 -c 'import json,sys
try: print(" ".join(a["data"] for a in json.load(sys.stdin).get("Answer",[]) if a.get("type")==1))
except Exception: print("")'
}
step "Проверка DNS: $DOMAIN → $SERVER_IP"
for i in $(seq 1 40); do
  IPS="$(resolve_a "$DOMAIN" || true)"
  if [[ " $IPS " == *" $SERVER_IP "* ]]; then ok "A-запись на месте ($IPS)"; break; fi
  [[ $i -eq 1 ]] && warn "Сейчас $DOMAIN → ${IPS:-ничего}. Создайте A-запись: $DOMAIN → $SERVER_IP. Жду до 10 минут…"
  [[ $i -eq 40 ]] && die "домен так и не указывает на $SERVER_IP. Проверьте A-запись и запустите скрипт ещё раз."
  sleep 15
done

for p in 80 443; do
  if ss -ltnH "( sport = :$p )" | grep -q .; then
    if ss -ltnpH "( sport = :$p )" | grep -q nginx; then systemctl stop nginx || true
    else die "порт $p уже занят: $(ss -ltnpH "( sport = :$p )" | head -1)"; fi
  fi
done

# -----------------------------------------------------------------------------
# 3. ПАКЕТЫ (здесь можно добавить свои пакеты)
# -----------------------------------------------------------------------------
step "Установка пакетов$([[ $UPGRADE -eq 1 ]] && echo ' и обновление системы')"
apt-get update -q
[[ $UPGRADE -eq 1 ]] && apt-get upgrade "${APT_OPTS[@]}" >/dev/null && ok "система обновлена"
apt-get install "${APT_OPTS[@]}" curl ca-certificates nginx ufw ipset qrencode python3 cron socat openssl tar >/dev/null
ok "базовые пакеты установлены"

# ═══════════════════════════════════════════════════════════════════════════
#  ★ ВАШИ ДОПОЛНИТЕЛЬНЫЕ КОМАНДЫ ЗДЕСЬ (до установки 3x-ui) ★
#  Пример: установка дополнительного ПО, настройка swap, файлов и т.д.
# ═══════════════════════════════════════════════════════════════════════════

# -----------------------------------------------------------------------------
# 4. СЕКРЕТЫ
# -----------------------------------------------------------------------------
PANEL_PORT="$(python3 -c 'import random,socket
while True:
    p=random.randint(20000,60000); s=socket.socket()
    try: s.bind(("127.0.0.1",p)); s.close(); print(p); break
    except OSError: pass')"
WEB_PATH="$(rnd_lower 16)"; SUB_PATH="$(rnd_lower 16)"; SUB_PORT=2096
XUI_USER="$(rnd 10)"; XUI_PASS="$(rnd 16)"
CERT_DIR="/root/cert/$DOMAIN"; SITE_DIR="/var/www/$DOMAIN"

# -----------------------------------------------------------------------------
# 5. ФАЙРВОЛ (ufw)
# -----------------------------------------------------------------------------
step "Фаервол: открываю только SSH, 80 и 443"
SSH_PORTS="$( (sshd -T 2>/dev/null || true) | awk '/^port /{print $2}' | sort -u | tr '\n' ' ')"
[[ -n "$SSH_PORTS" ]] || SSH_PORTS="$( (cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true) | awk 'tolower($1)=="port"{print $2}' | sort -u | tr '\n' ' ')"
SSH_PORTS="${SSH_PORTS:-22 }"
for p in $SSH_PORTS; do ufw allow "$p/tcp" >/dev/null; done
ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null
ufw --force enable >/dev/null
ok "ufw включён: ${SSH_PORTS}80 443"

# ═══════════════════════════════════════════════════════════════════════════
#  ★ ВАШИ ДОПОЛНИТЕЛЬНЫЕ КОМАНДЫ ЗДЕСЬ (настройка фаервола, ipset, fail2ban) ★
# ═══════════════════════════════════════════════════════════════════════════

# -----------------------------------------------------------------------------
# 6. САЙТ-ЗАГЛУШКА (nginx)
# -----------------------------------------------------------------------------
step "nginx и сайт-заглушка"
mkdir -p "$SITE_DIR" /var/www/acme "$CERT_DIR"
python3 - "$SITE_DIR/index.html" <<'PY'
import random, sys
sites = [
  ("Field Notes", "Walks, film cameras and quiet places", ["Morning fog by the lake", "Repairing an old rangefinder", "Autumn in the old town", "Developing film at home"]),
  ("Slow Kitchen", "Recipes that take their time", ["Sourdough, week three", "A soup for cold evenings", "Pickled everything", "The perfect omelette"]),
  ("Byte Garden", "Notes on small home servers", ["Reviving an old laptop", "Backups that actually work", "A quiet NAS build", "Learning nginx the slow way"]),
]
import html
E = html.escape
R = random.random
title, sub, posts = random.choice(sites)
posts = random.sample(posts, random.choice([3, 4]))
fonts = ["Georgia,serif", "system-ui,-apple-system,'Segoe UI',Roboto,sans-serif", "Verdana,Geneva,sans-serif"]
body_font = random.choice(fonts)
hue = random.randint(0, 359)
accent = "hsl(%d,%d%%,%d%%)" % (hue, random.randint(35, 60), random.randint(28, 38))
bg = random.choice(["#fff", "hsl(%d,30%%,97%%)" % hue, "hsl(%d,18%%,98%%)" % hue])
line = "hsl(%d,20%%,87%%)" % hue
tint = "hsl(%d,25%%,94%%)" % hue
W = random.choice([640, 680, 720, 760])
align = random.choice(["center", "left"])
mons = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"]
dates = sorted(random.sample([(m, d) for m in range(8, 12) for d in range(1, 29)], len(posts)), reverse=True)
dfmt = random.choice(["md", "dmy", "iso"])
def fmt(m, d):
  if dfmt == "md": return "%s %d" % (mons[m - 1], d)
  if dfmt == "dmy": return "%d %s 2026" % (d, mons[m - 1][:3])
  return "2026-%02d-%02d" % (m, d)
openers = ["A short note for future me.", "Nothing fancy, just what worked.", "Some notes after a few tries."]
closers = ["More photos soon.", "Part two is coming.", "I will update this if anything changes."]
read_time = R() < 0.5
def post(p, m, d):
  meta = fmt(m, d) + (" &middot; %d min read" % random.randint(2, 9) if read_time else "")
  return '<article><h2><a href="#">%s</a></h2><div class="meta">%s</div><p>%s %s</p></article>' % (E(p), meta, random.choice(openers), random.choice(closers))
posts_html = '<section class="posts">' + "".join(post(p, m, d) for p, (m, d) in zip(posts, dates)) + "</section>"
css = [
  "body{margin:0;font:%dpx/%s %s;color:#222;background:%s}" % (random.choice([16, 17, 18]), random.choice(["1.55", "1.6", "1.7"]), body_font, bg),
  "a{color:%s;text-decoration:none}a:hover{text-decoration:underline}" % accent,
  "h1,h2,h3{font-family:%s;line-height:1.25}" % body_font,
  ".in{max-width:%dpx;margin:0 auto;padding:0 20px}" % W,
  "header{padding:%dpx 0 %dpx;text-align:%s}" % (random.choice([36, 48, 60]), random.choice([24, 28, 32]), align),
  "h1{margin:0;font-size:%dpx}header p{margin:6px 0 0;color:#666}" % random.choice([30, 34, 38]),
  ".box{margin:28px 0;padding:14px 18px;background:%s;border-radius:%dpx}" % (tint, random.choice([0, 6, 10])),
  "footer{text-align:%s;color:#999;font-size:13px;padding:30px 0}" % align,
]
open(sys.argv[1], "w", encoding="utf-8").write(
  '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
  "<title>%s</title>\n<style>%s</style></head>\n<body><header><div class=\"in\"><h1>%s</h1><p>%s</p></div></header>"
  "<main>%s</main><footer><div class=\"in\">%s</div></footer></body></html>\n" % (
    E(title), "\n".join(css), E(title), E(sub), posts_html, "&copy; 2026 %s" % E(title)))
PY
cat > /etc/nginx/sites-available/vpn-site <<EOF
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    location /.well-known/acme-challenge/ { root /var/www/acme; }
    location / { return 301 https://$DOMAIN\$request_uri; }
}
EOF
rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/vpn-site /etc/nginx/sites-enabled/vpn-site
nginx -t >/dev/null 2>&1 && systemctl enable --now nginx >/dev/null 2>&1 && systemctl reload nginx
ok "порт 80 отдаёт проверку Let's Encrypt и редирект на https"

# ═══════════════════════════════════════════════════════════════════════════
#  ★ ВАШИ ДОПОЛНИТЕЛЬНЫЕ КОМАНДЫ ЗДЕСЬ (настройка nginx, дополнительные сайты) ★
# ═══════════════════════════════════════════════════════════════════════════

# -----------------------------------------------------------------------------
# 7. 3X-UI
# -----------------------------------------------------------------------------
step "Установка 3x-ui (официальный установщик)"
XUI_NONINTERACTIVE=1 XUI_SSL_MODE=none XUI_PANEL_PORT="$PANEL_PORT" XUI_WEB_BASE_PATH="$WEB_PATH" \
XUI_USERNAME="$XUI_USER" XUI_PASSWORD="$XUI_PASS" \
  bash <(curl -fsSL https://raw.githubusercontent.com/mhsanaei/3x-ui/master/install.sh) > /var/log/3xui-install.log 2>&1 \
  || die "установщик 3x-ui завершился с ошибкой, лог: /var/log/3xui-install.log"
/usr/local/x-ui/x-ui setting -listenIP 127.0.0.1 >/dev/null
systemctl restart x-ui
XUI_VER="$( (/usr/local/x-ui/x-ui -v 2>/dev/null || true) | head -1)"
ok "3x-ui ${XUI_VER} установлен, панель слушает только 127.0.0.1:$PANEL_PORT"

API_TOKEN="$(. /etc/x-ui/install-result.env 2>/dev/null; echo "${XUI_API_TOKEN:-}")"
if [[ -z "$API_TOKEN" ]]; then
  API_TOKEN="$(/usr/local/x-ui/x-ui setting -getApiToken -tokenName installer 2>/dev/null | grep -oE '[A-Za-z0-9_-]{24,}' | tail -1 || true)"
fi
[[ -n "$API_TOKEN" ]] || die "не удалось получить API-токен 3x-ui."
API="http://127.0.0.1:$PANEL_PORT/$WEB_PATH/panel/api"
api() { local m="$1" p="$2"; shift 2; curl -fsS -X "$m" -H "Authorization: Bearer $API_TOKEN" -H 'Content-Type: application/json' "$API$p" "$@"; }
wait_panel() { for _ in $(seq 1 30); do api GET /inbounds/list >/dev/null 2>&1 && return 0; sleep 2; done; die "панель 3x-ui не отвечает."; }
wait_panel

# ═══════════════════════════════════════════════════════════════════════════
#  ★ ВАШИ ДОПОЛНИТЕЛЬНЫЕ КОМАНДЫ ЗДЕСЬ (настройка 3x-ui через API до выпуска сертификата) ★
# ═══════════════════════════════════════════════════════════════════════════

# -----------------------------------------------------------------------------
# 8. СЕРТИФИКАТ LET'S ENCRYPT
# -----------------------------------------------------------------------------
step "Сертификат Let's Encrypt для $DOMAIN"
if [[ ! -x /root/.acme.sh/acme.sh ]]; then
  curl -fsSL https://get.acme.sh | sh -s email="admin@$DOMAIN" >/dev/null 2>&1 || die "не удалось установить acme.sh"
fi
ACME=/root/.acme.sh/acme.sh
$ACME --set-default-ca --server letsencrypt >/dev/null
set +e
$ACME --issue -d "$DOMAIN" -w /var/www/acme --keylength ec-384 > /var/log/3xui-acme.log 2>&1; rc=$?
set -e
[[ $rc -eq 0 || $rc -eq 2 ]] || die "Let's Encrypt не выдал сертификат (лог: /var/log/3xui-acme.log)."
$ACME --install-cert -d "$DOMAIN" --ecc --key-file "$CERT_DIR/privkey.pem" --fullchain-file "$CERT_DIR/fullchain.pem" \
  --reloadcmd "systemctl reload nginx; systemctl restart x-ui" >> /var/log/3xui-acme.log 2>&1 || die "не удалось установить сертификат"
ok "сертификат в $CERT_DIR, продлевается сам через nginx (webroot)"

# ═══════════════════════════════════════════════════════════════════════════
#  ★ ВАШИ ДОПОЛНИТЕЛЬНЫЕ КОМАНДЫ ЗДЕСЬ (после выпуска сертификата, до настройки nginx) ★
# ═══════════════════════════════════════════════════════════════════════════

# -----------------------------------------------------------------------------
# 9. NGINX ПОЛНОСТЬЮ
# -----------------------------------------------------------------------------
step "nginx: сайт, панель и подписка по секретным путям"
cat > /etc/nginx/sites-available/vpn-site <<EOF
map \$http_upgrade \$connection_upgrade { default upgrade; '' close; }

server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    location /.well-known/acme-challenge/ { root /var/www/acme; }
    location / { return 301 https://$DOMAIN\$request_uri; }
}

# 8001/8002 — fallback от Xray (TLS уже снят), 8443 — цель для Reality
server {
    listen 127.0.0.1:8001 proxy_protocol;
    listen 127.0.0.1:8002 http2 proxy_protocol;
    listen 127.0.0.1:8443 ssl http2 proxy_protocol;
    server_name $DOMAIN;

    ssl_certificate     $CERT_DIR/fullchain.pem;
    ssl_certificate_key $CERT_DIR/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;
    server_tokens off;
    absolute_redirect off;

    root $SITE_DIR;
    index index.html;

    location /$WEB_PATH/ {
        proxy_pass http://127.0.0.1:$PANEL_PORT;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
        proxy_read_timeout 3600s;
    }

    location /$SUB_PATH/ {
        proxy_pass http://127.0.0.1:$SUB_PORT;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }

    location / { try_files \$uri \$uri/ =404; }
}
EOF
nginx -t >/dev/null 2>&1 || { nginx -t; die "ошибка в конфиге nginx"; }
systemctl reload nginx
ok "nginx слушает 127.0.0.1:8001/8002/8443, снаружи только 80"

# ═══════════════════════════════════════════════════════════════════════════
#  ★ ВАШИ ДОПОЛНИТЕЛЬНЫЕ КОМАНДЫ ЗДЕСЬ (после перезагрузки nginx, до настроек панели) ★
# ═══════════════════════════════════════════════════════════════════════════

# -----------------------------------------------------------------------------
# 10. НАСТРОЙКИ ПАНЕЛИ
# -----------------------------------------------------------------------------
step "Настройки 3x-ui: подписка за nginx$([[ $RU_BLOCK -eq 1 ]] && echo ', запрет РФ')"
wait_panel
DEFAULT_XRAY='{}'
for _ in $(seq 1 10); do
  DEFAULT_XRAY="$(api GET /xray/getDefaultJsonConfig 2>/dev/null || true)"
  [[ "$DEFAULT_XRAY" == *'\"routing\"'* ]] && break
  sleep 2
done
systemctl stop x-ui
python3 - "$DOMAIN" "$SUB_PATH" "$SUB_PORT" "$RU_BLOCK" "$DEFAULT_XRAY" <<'PY'
import json, sqlite3, sys
domain, sub_path, sub_port, ru_block, default_xray = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1", sys.argv[5]
db = sqlite3.connect("/etc/x-ui/x-ui.db")
def get(k):
    r = db.execute("select value from settings where key=?", (k,)).fetchone()
    return r[0] if r else None
def put(k, v):
    if db.execute("select 1 from settings where key=?", (k,)).fetchone():
        db.execute("update settings set value=? where key=?", (v, k))
    else:
        db.execute("insert into settings(key, value) values(?, ?)", (k, v))
put("subEnable", "true"); put("subListen", "127.0.0.1"); put("subPort", sub_port)
put("subPath", f"/{sub_path}/"); put("subURI", f"https://{domain}/{sub_path}/")
put("webListen", "127.0.0.1"); put("webCertFile", ""); put("webKeyFile", ""); put("subCertFile", ""); put("subKeyFile", "")
if ru_block:
    cfg = get("xrayTemplateConfig")
    try:
        cfg = json.loads(cfg) if cfg else json.loads(default_xray).get("obj", json.loads(default_xray))
        if isinstance(cfg, str): cfg = json.loads(cfg)
    except Exception:
        cfg = None
    if isinstance(cfg, dict) and "routing" in cfg:
        r = cfg["routing"]; r["domainStrategy"] = "IPIfNonMatch"
        rules = r.setdefault("rules", [])
        rules.append({"type": "field", "domain": ["domain:googlevideo.com", "domain:youtube.com", "domain:ytimg.com", "domain:ggpht.com", "domain:youtubei.googleapis.com"], "outboundTag": "direct"})
        rules.append({"type": "field", "ip": ["ext:geoip_RU.dat:ru"], "outboundTag": "blocked"})
        rules.append({"type": "field", "domain": ["ext:geosite_RU.dat:ru-available-only-inside", "regexp:.*\\.ru$"], "outboundTag": "blocked"})
        put("xrayTemplateConfig", json.dumps(cfg))
        print("ru-block: ok")
    else:
        print("ru-block: SKIPPED (no template)")
db.commit()
PY
systemctl start x-ui
wait_panel
ok "подписка спрятана за nginx (127.0.0.1:$SUB_PORT)"

# ═══════════════════════════════════════════════════════════════════════════
#  ★ ВАШИ ДОПОЛНИТЕЛЬНЫЕ КОМАНДЫ ЗДЕСЬ (после настройки панели, до создания подключения) ★
# ═══════════════════════════════════════════════════════════════════════════

# -----------------------------------------------------------------------------
# 11. ПОДКЛЮЧЕНИЕ И КЛИЕНТ
# -----------------------------------------------------------------------------
step "Подключение $([[ $MODE == reality ]] && echo 'VLESS + Reality selfsteal' || echo 'VLESS + TLS + Vision') на 443"
XRAY_BIN="/usr/local/x-ui/bin/xray-linux-$XARCH"
if [[ $MODE == reality ]]; then
  KEYS="$($XRAY_BIN x25519)"
  R_PRIV="$(echo "$KEYS" | awk -F': *' 'tolower($1) ~ /private/ {print $2; exit}')"
  R_PUB="$(echo "$KEYS" | awk -F': *' 'tolower($1) ~ /public|password/ {print $2; exit}')"
  [[ -n "$R_PRIV" && -n "$R_PUB" ]] || die "не удалось создать ключи Reality"
fi
INBOUND_JSON="$(python3 - "$MODE" "$DOMAIN" "$CERT_DIR" "${R_PRIV:-}" "${R_PUB:-}" <<'PY'
import json, secrets, sys
mode, domain, cert_dir, priv, pub = sys.argv[1:6]
ib = {"enable": True, "remark": "VLESS-Reality" if mode == "reality" else "VLESS-TLS-Vision", "listen": "", "port": 443,
      "protocol": "vless", "expiryTime": 0, "total": 0, "shareAddrStrategy": "custom", "shareAddr": domain,
      "settings": {"clients": [], "decryption": "none", "encryption": "none"},
      "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}}
if mode == "reality":
    ib["streamSettings"] = {"network": "tcp", "tcpSettings": {"acceptProxyProtocol": False, "header": {"type": "none"}},
        "security": "reality", "realitySettings": {"show": False, "xver": 1, "target": "127.0.0.1:8443", "serverNames": [domain],
        "privateKey": priv, "minClientVer": "", "maxClientVer": "", "maxTimediff": 0,
        "shortIds": [secrets.token_hex(n) for n in (8, 4, 6, 2)],
        "settings": {"publicKey": pub, "fingerprint": "firefox", "serverName": "", "spiderX": "/"}}}
else:
    ib["streamSettings"] = {"network": "tcp", "tcpSettings": {"acceptProxyProtocol": False, "header": {"type": "none"}},
        "security": "tls", "tlsSettings": {"serverName": domain, "minVersion": "1.2", "maxVersion": "1.3", "cipherSuites": "",
        "rejectUnknownSni": False, "certificates": [{"certificateFile": f"{cert_dir}/fullchain.pem", "keyFile": f"{cert_dir}/privkey.pem",
        "ocspStapling": 0, "oneTimeLoading": False, "usage": "encipherment", "buildChain": False}],
        "alpn": ["h2", "http/1.1"], "settings": {"fingerprint": "firefox"}}}
print(json.dumps(ib))
PY
)"
RESP="$(api POST /inbounds/add -d "$INBOUND_JSON")"
INBOUND_ID="$(echo "$RESP" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d.get("success"),d.get("msg");print(d["obj"]["id"])')" \
  || die "панель не создала подключение: $RESP"
if [[ $MODE == tls ]]; then
  api POST "/inbounds/$INBOUND_ID/fallbacks" -d '{"fallbacks":[{"childId":0,"dest":"127.0.0.1:8001","xver":1,"sortOrder":0},{"childId":0,"alpn":"h2","dest":"127.0.0.1:8002","xver":1,"sortOrder":1}]}' >/dev/null \
    || die "не удалось добавить fallback на nginx"
fi
ok "подключение #$INBOUND_ID создано$([[ $MODE == tls ]] && echo ', fallback на nginx настроен')"

CLIENT_JSON="$(python3 -c 'import json,sys;print(json.dumps({"client":{"email":sys.argv[1],"flow":"xtls-rprx-vision","enable":True,"limitIp":0,"totalGB":0,"expiryTime":0},"inboundIds":[int(sys.argv[2])]}))' "$CLIENT" "$INBOUND_ID")"
api POST /clients/add -d "$CLIENT_JSON" | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d.get("success"),d.get("msg")' \
  || die "не удалось создать клиента $CLIENT"
SUB_ID="$(api GET "/clients/get/$CLIENT" | python3 -c 'import json,sys;d=json.load(sys.stdin)["obj"];d=d.get("client",d);print(d["subId"])')"
SUB_URL="https://$DOMAIN/$SUB_PATH/$SUB_ID"
systemctl restart x-ui
wait_panel
ok "клиент $CLIENT создан"

# ═══════════════════════════════════════════════════════════════════════════
#  ★ ВАШИ ДОПОЛНИТЕЛЬНЫЕ КОМАНДЫ ЗДЕСЬ (после создания клиента, до бан РКН) ★
# ═══════════════════════════════════════════════════════════════════════════

# -----------------------------------------------------------------------------
# 12. БАН СКАНЕРОВ РКН
# -----------------------------------------------------------------------------
if [[ $RKN -eq 1 ]]; then
  step "Бан подсетей сканеров РКН"
  cat > /usr/local/sbin/rkn-blocklist-update.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
URLS=(
  https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/antiscanner.list
  https://raw.githubusercontent.com/tread-lightly/CyberOK_Skipa_ips/refs/heads/main/lists/skipa_cidr.txt
)
ASNS="61280"
EXTRA="85.142.100.0/24 46.161.48.0/22 95.215.0.0/24 45.91.64.0/24"
ALLOW=/etc/rkn-allow.txt
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
for u in "${URLS[@]}"; do curl -fsSL --retry 3 --max-time 60 "$u" >> "$T/raw" || echo "WARN: $u" >&2; echo >> "$T/raw"; done
for a in $ASNS; do curl -fsSL --max-time 60 "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$a" | grep -oE '"prefix": ?"[^"]+"' | cut -d'"' -f4 >> "$T/raw" || true; done
echo "$EXTRA" | tr ' ' '\n' >> "$T/raw"
sed -e 's/#.*//' -e 's/[[:space:]]//g' "$T/raw" | grep -E '^[0-9a-fA-F:.]+(/[0-9]{1,3})?$' | sort -u > "$T/all" || true
N=$(wc -l < "$T/all"); [ "$N" -ge 50 ] || { echo "мало записей ($N), оставляю старые наборы" >&2; exit 1; }
{ echo "create rkn4_tmp hash:net family inet hashsize 4096 maxelem 131072"
  echo "create rkn6_tmp hash:net family inet6 hashsize 1024 maxelem 32768"
  awk '!/:/{print "add rkn4_tmp "$0} /:/{print "add rkn6_tmp "$0}' "$T/all"
  if [ -s "$ALLOW" ]; then sed -e 's/#.*//' "$ALLOW" | awk 'NF && $1 !~ /:/ {print "add rkn4_tmp "$1" nomatch"}'; fi
} > "$T/restore"
ipset list -n rkn4 >/dev/null 2>&1 || ipset create rkn4 hash:net family inet hashsize 4096 maxelem 131072
ipset list -n rkn6 >/dev/null 2>&1 || ipset create rkn6 hash:net family inet6 hashsize 1024 maxelem 32768
ipset destroy rkn4_tmp 2>/dev/null || true; ipset destroy rkn6_tmp 2>/dev/null || true
ipset restore -exist < "$T/restore"
ipset swap rkn4_tmp rkn4 && ipset swap rkn6_tmp rkn6
ipset destroy rkn4_tmp && ipset destroy rkn6_tmp
{ ipset save rkn4; ipset save rkn6; } > /etc/ipset-rkn.conf.new && mv /etc/ipset-rkn.conf.new /etc/ipset-rkn.conf
echo "OK: $N подсетей"
EOF
  chmod +x /usr/local/sbin/rkn-blocklist-update.sh
  [[ -f /etc/rkn-allow.txt ]] || printf '# Свои IPv4-адреса или подсети, которые нельзя банить (по одному в строке)\n' > /etc/rkn-allow.txt
  cat > /etc/systemd/system/rkn-ipset-restore.service <<'EOF'
[Unit]
Description=Restore RKN ipsets before ufw
DefaultDependencies=no
After=local-fs.target
Before=ufw.service network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '[ -s /etc/ipset-rkn.conf ] && ipset restore -exist -f /etc/ipset-rkn.conf; ipset list -n rkn4 >/dev/null 2>&1 || ipset create rkn4 hash:net family inet hashsize 4096 maxelem 131072; ipset list -n rkn6 >/dev/null 2>&1 || ipset create rkn6 hash:net family inet6 hashsize 1024 maxelem 32768'
[Install]
WantedBy=ufw.service
EOF
  cat > /etc/systemd/system/rkn-blocklist-update.service <<'EOF'
[Unit]
Description=Update RKN scanners ipset blocklists
Wants=network-online.target
After=network-online.target rkn-ipset-restore.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/rkn-blocklist-update.sh
EOF
  cat > /etc/systemd/system/rkn-blocklist-update.timer <<'EOF'
[Unit]
Description=Daily RKN blocklist update
[Timer]
OnCalendar=*-*-* 05:00:00
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now rkn-ipset-restore.service >/dev/null 2>&1
  /usr/local/sbin/rkn-blocklist-update.sh || warn "списки не скачались, таймер повторит завтра"
  for f in /etc/ufw/before.rules:ufw-before-input:rkn4 /etc/ufw/before6.rules:ufw6-before-input:rkn6; do
    IFS=: read -r file chain set <<< "$f"
    grep -q "match-set $set src" "$file" || sed -i "/^-A $chain -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT/a # RKN/gov blocklist (только новые входящие)\n-A $chain -m set --match-set $set src -m limit --limit 10/min -j LOG --log-prefix \"RKN-DROP: \"\n-A $chain -m set --match-set $set src -j DROP" "$file"
  done
  systemctl enable --now rkn-blocklist-update.timer >/dev/null 2>&1
  ufw reload >/dev/null
  ok "в бане $(ipset list rkn4 2>/dev/null | grep -c '^[0-9]' || echo 0) подсетей IPv4, обновление раз в сутки"
fi

# ═══════════════════════════════════════════════════════════════════════════
#  ★ ВАШИ ДОПОЛНИТЕЛЬНЫЕ КОМАНДЫ ЗДЕСЬ (после бан РКН, до проверки) ★
# ═══════════════════════════════════════════════════════════════════════════

# -----------------------------------------------------------------------------
# 13. ПРОВЕРКА
# -----------------------------------------------------------------------------
step "Проверка"
FAIL=0
sleep 3
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "https://$DOMAIN/" || true)"
[[ "$code" == 200 ]] && ok "https://$DOMAIN/ открывает сайт-заглушку" || { warn "сайт-заглушка ответил $code"; FAIL=1; }
SUB_BODY="$(curl -fsS --max-time 15 "$SUB_URL" || true)"
VLESS_LINK="$(echo "$SUB_BODY" | base64 -d 2>/dev/null | grep -m1 '^vless://' || true)"
[[ -n "$VLESS_LINK" ]] && ok "подписка отдаёт ссылку vless://" || { warn "подписка не отдала ссылку"; FAIL=1; }
if [[ -n "$VLESS_LINK" ]]; then
  python3 - "$VLESS_LINK" > /tmp/xui-selftest.json <<'PY'
import json, sys, urllib.parse
u = urllib.parse.urlparse(sys.argv[1]); q = dict(urllib.parse.parse_qsl(u.query))
ss = {"network": "tcp", "security": q.get("security", "tls")}
if ss["security"] == "reality":
    ss["realitySettings"] = {"serverName": q.get("sni"), "fingerprint": q.get("fp", "firefox"), "publicKey": q.get("pbk"), "shortId": q.get("sid", ""), "spiderX": q.get("spx", "/")}
else:
    ss["tlsSettings"] = {"serverName": q.get("sni"), "fingerprint": q.get("fp", "firefox"), "alpn": q.get("alpn", "h2,http/1.1").split(",")}
print(json.dumps({"log": {"loglevel": "none"}, "inbounds": [{"listen": "127.0.0.1", "port": 10899, "protocol": "socks"}],
  "outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": u.hostname, "port": u.port, "users": [{"id": u.username, "encryption": "none", "flow": q.get("flow", "")}]}]}, "streamSettings": ss}]}))
PY
  $XRAY_BIN run -c /tmp/xui-selftest.json >/dev/null 2>&1 & XP=$!
  sleep 2
  VIA="$(curl -s --max-time 15 -x socks5h://127.0.0.1:10899 https://api.ipify.org || true)"
  kill $XP 2>/dev/null || true; rm -f /tmp/xui-selftest.json
  [[ "$VIA" == "$SERVER_IP" ]] && ok "тестовое подключение через VPN работает (выход: $VIA)" || { warn "тестовое подключение не прошло (ответ: ${VIA:-нет})"; FAIL=1; }
fi

# -----------------------------------------------------------------------------
# 14. ИТОГ
# -----------------------------------------------------------------------------
PANEL_URL="https://$DOMAIN/$WEB_PATH/"
umask 077
cat > /root/3xui-info.txt <<EOF
Панель 3x-ui:   $PANEL_URL
Логин:          $XUI_USER
Пароль:         $XUI_PASS
Подписка ($CLIENT): $SUB_URL
Ссылка VLESS:   ${VLESS_LINK:-см. панель}
EOF
echo
echo -e "${C_G}════════════════════════════════════════════════════════════════${C_0}"
echo -e "${C_G}  Готово$([[ $FAIL -eq 1 ]] && echo ', но часть проверок не прошла (см. выше)')${C_0}"
echo -e "${C_G}════════════════════════════════════════════════════════════════${C_0}"
echo -e "  Панель:   ${C_B}$PANEL_URL${C_0}"
echo -e "  Логин:    $XUI_USER"
echo -e "  Пароль:   $XUI_PASS"
echo
echo -e "  Подписка для приложения (Happ, v2RayTun, Hiddify, v2rayNG, v2rayN):"
echo -e "  ${C_B}$SUB_URL${C_0}"
echo
qrencode -t ansiutf8 -m 1 "$SUB_URL" 2>/dev/null || true
echo -e "  Всё это сохранено в /root/3xui-info.txt"
echo -e "  В приложении включите раздельную маршрутизацию «Россия напрямую»$([[ $RU_BLOCK -eq 1 ]] && echo ' — сервер в РФ не ходит')."
echo
