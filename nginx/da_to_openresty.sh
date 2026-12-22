#!/usr/bin/env bash
# ============================================================
# /usr/local/openresty/nginx/conf/scripts/da_to_openresty.sh
#
# Đọc cấu trúc dữ liệu DirectAdmin → sinh OpenResty antibot conf
#
# Kiến trúc proxy (no-upstream):
#   Client → 0.0.0.0:80/443 (OpenResty, terminate TLS)
#          → proxy_pass → Apache 127.0.0.1:8080 (HTTP)
#                       → Apache 127.0.0.1:8081 (HTTPS)
#
#   Dùng direct IP thay vì upstream block để:
#   - $remote_addr luôn là IP thật của client
#   - Không cần keepalive pool gây phức tạp với body_filter
#   - Tránh lỗi Content-Length khi body_filter inject JS
#
# Attack 3 — Beacon injection (two-phase design):
#   access phase    → ctx.inject_candidate  (client muốn HTML? — từ Accept header)
#   header_filter   → ctx.browser_needed    (server thực sự trả HTML? — từ Content-Type)
#   body_filter     → inject beacon JS      (chỉ khi browser_needed đã được xác nhận)
#
#   Nguyên tắc: không bao giờ xóa Content-Length của CSS/JS/image
#   vì quyết định inject chỉ được confirm khi biết Content-Type thực của response.
#
# Nguồn dữ liệu DirectAdmin:
#   ${DA_DATA_DIR}/${user}/user.conf
#   ${DA_DATA_DIR}/${user}/domains.list
#   ${DA_DATA_DIR}/${user}/domains/${domain}.conf
#   ${DA_DATA_DIR}/${user}/domains/${domain}.pointers
#     format: domainpointer=type=alias  → lấy phần trước = đầu tiên
#   ${DA_DATA_DIR}/${user}/domains/${domain}.subdomains
#     format: subdomain (prefix, không có domain)
#
# Output:
#   ${OR_USER_DIR}/${user}/domains/${domain}.conf       ← main domain
#   ${OR_USER_DIR}/${user}/domains/${fqdn}.conf         ← subdomain
#   Pointer domains: thêm vào server_name, không tạo file riêng
#
# Usage:
#   sudo bash da_to_openresty.sh
#   sudo bash da_to_openresty.sh --user USERNAME
#   sudo bash da_to_openresty.sh --domain DOMAIN
#   sudo bash da_to_openresty.sh --dry-run
#   sudo bash da_to_openresty.sh --install-hooks
#   sudo bash da_to_openresty.sh --user U --domain D --remove
#   sudo bash da_to_openresty.sh --reconcile        (cron 1 phut, xem duoi)
#   sudo bash da_to_openresty.sh --fix-hairpin <IP-public>
#                                (ap rule DNAT TCP/80 neu NAT hong; IP phai
#                                 khop IP script do duoc — operator xac nhan)
# ============================================================

set -uo pipefail

DA_DATA_DIR="/usr/local/directadmin/data/users"
OR_CONF_DIR="/usr/local/openresty/nginx/conf"
OR_USER_DIR="${OR_CONF_DIR}/user"
OR_BIN="/usr/local/openresty/nginx/sbin/nginx"
SCRIPT_PATH="$(readlink -f "$0")"

# Moc thoi gian cua lan reload thanh cong gan nhat — `--reconcile` so mtime cua
# conf voi file nay. Dat trong /var/run (tmpfs, mat sau reboot): moc mat thi
# reconcile reload MOT lan roi tao lai — vo hai, va dung huong an toan.
STAMP_FILE="/var/run/antibot_reload.stamp"

APACHE_HTTP="127.0.0.1:8080"
APACHE_HTTPS="127.0.0.1:8081"

FILTER_USER=""
FILTER_DOMAIN=""
DRY_RUN=false
QUIET=false
INSTALL_HOOKS=false
DO_REMOVE=false
IMPORT_GOODBOTS=false
DO_RECONCILE=false
DO_FIX_HAIRPIN=false
HAIRPIN_CONFIRM_IP=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --user)          FILTER_USER="$2";   shift 2 ;;
        --domain)        FILTER_DOMAIN="$2"; shift 2 ;;
        --dry-run)       DRY_RUN=true;       shift   ;;
        --quiet)         QUIET=true;         shift   ;;
        --install-hooks) INSTALL_HOOKS=true; shift   ;;
        --import-goodbots) IMPORT_GOODBOTS=true; shift ;;
        --remove)        DO_REMOVE=true;     shift   ;;
        --reconcile)     DO_RECONCILE=true;  shift   ;;
        --fix-hairpin)   DO_FIX_HAIRPIN=true; shift
                         # Chi nuot tham so ke tiep khi no LA mot IPv4.
                         if [[ "${1:-}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
                             HAIRPIN_CONFIRM_IP="$1"; shift
                         fi ;;
        *) shift ;;
    esac
done

G='\033[0;32m'; R='\033[0;31m'; Y='\033[1;33m'; B='\033[0;34m'; N='\033[0m'
ok()   { $QUIET || echo -e "${G}[OK]${N}    $*"; }
fail() { echo -e "${R}[FAIL]${N}  $*" >&2; }
info() { $QUIET || echo -e "${B}[INFO]${N}  $*"; }
warn() { echo -e "${Y}[WARN]${N}  $*" >&2; }

[ -f "$OR_BIN" ]      || { fail "OpenResty binary not found: $OR_BIN"; exit 1; }
[ -d "$DA_DATA_DIR" ] || { fail "DA data dir not found: $DA_DATA_DIR"; exit 1; }

# ── DA helpers ────────────────────────────────────────────────

da_get() {
    local file="$1" key="$2" default="${3:-}"
    local val
    val=$(grep -m1 "^${key}=" "$file" 2>/dev/null | cut -d= -f2-)
    echo "${val:-$default}"
}

get_user_ip() {
    local user="$1"
    local user_conf="${DA_DATA_DIR}/${user}/user.conf"
    local ip
    ip=$(da_get "$user_conf" "ip" "")
    [ -z "$ip" ] && ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    echo "$ip"
}

# ── ensure_cert_combined: lap buoc DA bo sot ─────────────────
# DA tren fleet nay cap cert nhung KHONG sinh `.cert.combined` — no in
# "Not using nginx or nginx_proxy, so won't combine certs" vi custombuild
# khai webserver=apache. Dung: OpenResty KHONG do custombuild quan ly, nen
# dung bat `nginx_proxy` de chua — lam vay la dung mot nginx thu hai cua DA
# tranh cong 80/443 voi OpenResty.
#
# `has_ssl_cert()` la CONG DUY NHAT quyet dinh co sinh block 443, va MOI
# duong sinh conf deu di qua day: 18 hook DA, cron --reconcile, chay tay
# khong tham so, --user X, --domain Y, restore backup, cap cert bang CLI.
# Nen ghep o DAY phu toan bo. Va theo tung hook thi KHONG phu: restore
# backup khong ban ssl_save_post, domain tao truoc khi cai hook cung vay.
#
# Thieu buoc nay, hai trieu chung khac nhau nhung cung mot goc:
#   domain moi   -> khong co block 443 -> Cloudflare Full/Strict tra 520
#   cert gia han -> `.cert.combined` giu cert CU -> het han -> 526 dong loat
# Ca hai do tren cloud183-158 ngay 10-12-2026: 9 domain, 8 sau Cloudflare.
# Trieu chung 526 nguy hiem hon vi no no ra cung luc tren moi domain, vao
# mot ngay khong ai nho da sua gi.
#
# Dieu kien ghep la `.cert` MOI HON `.cert.combined` nen goi lap lai vo hai
# (`has_ssl_cert` duoc goi 4 lan moi domain: :416 block chinh, :579 mail,
# :681 subdomain).
#
# Quyen `644 diradmin:access`: cert la du lieu CONG KHAI — moi client nhan
# duoc no khi bat tay TLS — chi `.key` moi can chat. Va worker nginx PHAI
# doc duoc: master doc cert bang root luc reload nen `nginx -t` van qua voi
# quyen sai, loi chi hien ra o worker khi chon cert theo SNI.
ensure_cert_combined() {
    local user="$1" domain="$2"
    local b="${DA_DATA_DIR}/${user}/domains/${domain}"

    [ -s "$b.cert" ] || return 0

    # Kiem kieu file TRUOC guard idempotent. `-s` tra TRUE cho thu muc, nen
    # neu `.cert.combined` la thu muc thi guard duoi se `return 0` va moi phep
    # kiem sau do khong bao gio toi duoc — hong trong im lang. Harness ca 10
    # bat dung thu tu nay 10-12-2026.
    if [ -e "$b.cert.combined" ] && [ ! -f "$b.cert.combined" ]; then
        warn "  .cert.combined khong phai file thuong, bo qua: ${domain}"
        return 1
    fi

    [ -s "$b.cert.combined" ] && [ ! "$b.cert" -nt "$b.cert.combined" ] && return 0

    # Kiem CHINH `.cert` TRUOC khi noi. Kiem file DA GHEP thi KHONG du:
    # `openssl x509` doc PEM dau tien NO TIM THAY, nen mot `.cert` rac noi voi
    # `.cacert` hop le van qua phep kiem — trong khi nginx doc cert DAU TIEN lam
    # cert la, tuc file do lam nginx khong nap duoc. Harness ca 5 bat dung loi
    # nay ngay 10-12-2026: ban dau chi kiem file ghep, va no DA PHA ban cu.
    if ! openssl x509 -in "$b.cert" -noout >/dev/null 2>&1; then
        warn "  .cert khong hop le, giu nguyen ban cu: ${domain}"
        return 1
    fi

    if [ -s "$b.cacert" ]; then
        cat "$b.cert" "$b.cacert" > "$b.cert.combined.tmp" 2>/dev/null || return 1
    else
        cp "$b.cert" "$b.cert.combined.tmp" 2>/dev/null || return 1
    fi

    # Kiem TRUOC khi thay the. Mot file rac o day lam nginx khong nap duoc
    # ca may, con cert cu thi chi hong rieng domain do — nen giu cert cu.
    if ! openssl x509 -in "$b.cert.combined.tmp" -noout >/dev/null 2>&1; then
        rm -f "$b.cert.combined.tmp"
        warn "  cert khong hop le, giu nguyen ban cu: ${domain}"
        return 1
    fi

    # Dich da duoc kiem la file thuong o dau ham. Van kiem `mv` that bai (dia
    # day, quyen) va don tmp: `mv` vao THU MUC thi THANH CONG — no chuyen file
    # vao trong — nen rc=0 khong du de ket luan da thay the dung cho.
    if ! mv -f "$b.cert.combined.tmp" "$b.cert.combined"; then
        rm -f "$b.cert.combined.tmp"
        warn "  khong thay the duoc .cert.combined: ${domain}"
        return 1
    fi
    chown diradmin:access "$b.cert.combined" 2>/dev/null
    chmod 644 "$b.cert.combined"
    info "  ghep .cert.combined (DA bo sot): ${domain}"
}

has_ssl_cert() {
    local user="$1" domain="$2"
    ensure_cert_combined "$user" "$domain"
    [ -f "${DA_DATA_DIR}/${user}/domains/${domain}.cert.combined" ] && \
    [ -f "${DA_DATA_DIR}/${user}/domains/${domain}.key" ]
}

# Normalize ssl flag: DA dùng "1","on","ON","yes","YES" → true
is_ssl_on() {
    local val="${1,,}"
    [[ "$val" == "1" || "$val" == "on" || "$val" == "yes" ]]
}

# ── Read pointer domains từ ${domain}.pointers ───────────────
# Format mỗi dòng: domainpointer=type=alias
# → lấy phần trước dấu = đầu tiên
get_pointers() {
    local user="$1" domain="$2"
    local ptr_file="${DA_DATA_DIR}/${user}/domains/${domain}.pointers"
    [ -f "$ptr_file" ] || return 0

    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%%#*}"
        line="${line// /}"
        [ -z "$line" ] && continue
        local ptr_domain="${line%%=*}"
        [ -z "$ptr_domain" ] && continue
        echo "$ptr_domain"
    done < "$ptr_file"
}

# ── Read subdomains từ ${domain}.subdomains ───────────────────
# Format mỗi dòng: subdomain prefix (không có domain)
get_subdomains() {
    local user="$1" domain="$2"
    local sub_file="${DA_DATA_DIR}/${user}/domains/${domain}.subdomains"
    [ -f "$sub_file" ] || return 0

    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%%#*}"
        line="${line// /}"
        [ -z "$line" ] && continue
        echo "$line"
    done < "$sub_file"
}

# ── Static file fast path (shared across HTTP and HTTPS) ─────
# File tồn tại trên disk → nginx serve + cache 7 ngày (không qua Apache).
# File không tồn tại      → fallback @static_backend → Apache (.htaccess rewrite).
#   (Trước đây `=404` tại nginx: nhanh nhưng làm vỡ site có .htaccess rewrite
#    asset vào thư mục con — sự cố mhs.vn 2026-09-22, Botble/Laravel.)
# Antibot vẫn chạy trong access_by_lua (ở server level) — detect bot quét asset.
#
# Deviation từ DA default (dùng @backend fallback): aggressive hơn vì:
#   - 99%+ plugin caching (WP Rocket, Autoptimize, Elementor, …) generate
#     file lên disk rồi reference → file tồn tại → serve bởi nginx, OK.
#   - Dynamic .css/.js qua PHP hiếm; nếu có plugin đặc biệt cần, add
#     exception riêng per-path với prefix `^~` ưu tiên hơn regex.
#   - Broken reference (theme thiếu file) → 404 nhanh thay vì WP 4s.
#   - TUYỆT ĐỐI KHÔNG thêm xml/txt/json vào regex: sitemap.xml, robots.txt (ảo),
#     feed là PHP-ĐỘNG (không có file disk) → `=404` sẽ trả 404 chết người, phá
#     SEO (Google không đọc được sitemap/robots). Chúng PHẢI rơi xuống `location /`
#     để proxy về Apache/PHP. File .xml/.txt/.json tĩnh thật (manifest/ads.txt…)
#     vẫn được Apache serve đúng, chỉ không nginx-cache — volume thấp, chấp nhận.
static_fastpath() {
    # ── ACME challenge: BAT BUOC bypass AntiBot ──────────────────────────
    # Validation server cua Let's Encrypt khong chay JS, khong co JA3 trinh
    # duyet that, khong cookie → bi cham diem nhu bot la va bi chan/challenge.
    # Trieu chung: "FAILED HTTP CHECKS" tren TOAN BO host trong trang ACME cua
    # DA, ke ca chinh domain goc. Voi admin_ssl_cert_on_create=1 thi DA tu xin
    # cert theo lich poll ⇒ hong hang loat, am tham.
    #
    # `^~` la bat buoc: no thang MOI regex location, dam bao khoi static ben
    # duoi khong cuop mat. `access_by_lua_block { return; }` vo hieu hoa AntiBot
    # o tang location — dung mau da dung cho /antibot/verify.
    #
    # DOC THANG TU DIA, KHONG proxy ve Apache. DirectAdmin ghi MOI token ACME
    # (moi domain, moi SAN) vao thu muc dung chung /var/www/html/.well-known/
    # acme-challenge/, va Apache co Alias toan cuc anh xa duong nay cua MOI
    # vhost ve do. Bang chung: hostname.conf do chinh DA sinh ra dung
    # `root /var/www/html/`. → KHONG dung public_html cua domain.
    #
    # Vi sao KHONG proxy_pass (ca hai deu da xay ra tren production):
    #   * Domain bat ep HTTPS (hoac WordPress siteurl https://) → Apache tra
    #     301 cho chinh duong challenge; chua co cert thi https:// roi vao
    #     default_server `return 444` → validation chet.
    #   * Block HTTPS goi `static_fastpath https` (location / di :8081) nhung
    #     khoi ACME lai proxy ve :8080 → Apache thay request khong phai HTTPS
    #     → 301 lai sang https → lap vo han.
    # Doc tu dia: hop HTTP dau tien tra 200 ngay, khong phu thuoc scheme.
    #
    # Ham nay duoc goi trong CA HAI block HTTP va HTTPS nen chi can viet 1 lan.
    cat << 'LEOF'
    location ^~ /.well-known/acme-challenge/ {
        access_by_lua_block { return; }
        access_log   off;
        root         /var/www/html;
        default_type text/plain;
        try_files    $uri =404;
    }
LEOF
    # Fallback ve Apache khi file KHONG co tren disk (giong DA default @backend).
    # Bat buoc cho site co .htaccess rewrite vao thu muc con (Laravel/Botble
    # dat source trong public_html, asset nam o public_html/public/...):
    # `=404` o day tra 404 ma request khong bao gio toi duoc .htaccess.
    local backend proxy_ssl="" fwd_proto
    if [ "${1:-http}" = "https" ]; then
        backend="https://${APACHE_HTTPS}"
        proxy_ssl='        proxy_ssl_server_name on;
        proxy_ssl_name        $host;
        proxy_ssl_verify      off;'
        fwd_proto="https"
    else
        backend="http://${APACHE_HTTP}"
        fwd_proto='$scheme'
    fi
    cat << LEOF
    location ~* \.(js|css|png|jpg|jpeg|gif|svg|webp|woff2?|ttf|eot|otf|ico|map|mp4|webm|mp3|ogg|ogv|m4a|m4v|pdf|zip|7z|rar|tgz|gz|htc)\$ {
        try_files \$uri @static_backend;
        expires 7d;
        add_header Cache-Control "public, immutable";
        access_log off;
    }

    # AntiBot da chay 1 lan o lan vao dau (server-level access_by_lua).
    # Named location = internal redirect → access phase chay LAI → tat o day
    # de khong cham diem 2 lan cho cung 1 request.
    location @static_backend {
        access_by_lua_block { return; }
        access_log off;
        proxy_pass ${backend};
${proxy_ssl}
        proxy_set_header Host              \$host;
        proxy_set_header X-Client-IP       \$antibot_client_ip;
        proxy_set_header X-Forwarded-For   \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto ${fwd_proto};
        proxy_set_header X-Forwarded-Host  \$host;
        proxy_set_header X-Forwarded-Port  \$server_port;
        proxy_hide_header Upgrade;
    }
LEOF
}

# ── Antibot internal locations (shared across HTTP and HTTPS) ─
antibot_locations() {
    cat << 'LEOF'
    location = /antibot/verify {
        access_by_lua_block { return; }
        content_by_lua_block {
            local v = require "antibot.enforcement.challenge.verify_token"
            v.handle()
        }
    }
    location = /antibot/beacon {
        access_by_lua_block { return; }
        content_by_lua_block {
            require("antibot.detection.browser.beacon_handler").handle()
        }
    }
    location = /antibot/debug {
        access_by_lua_block {
            if ngx.var.remote_addr ~= "127.0.0.1" then
                ngx.exit(403); return
            end
        }
        content_by_lua_block {
            local e = require "antibot.enforcement.decision.engine"
            ngx.header["Content-Type"] = "application/json"
            local t = e.thresholds()
            ngx.say(string.format(
                '{"version":"4.3.5","monitor":%d,"challenge":%d,"block":%d}',
                t.monitor, t.challenge, t.block))
        }
    }
LEOF
}

# ── Generate conf cho 1 domain/subdomain ──────────────────────
# Args:
#   $1 user
#   $2 fqdn          — domain hoặc sub.domain
#   $3 parent_domain — rỗng nếu là main domain
#   $4 server_names  — space-separated list
#   $5 has_ssl       — "1" hoặc "0"
#   $6 cert_domain   — domain chứa cert (có thể = $2 hoặc parent)
#   $7 server_ip     — IP của user (từ DA user.conf)
generate_conf() {
    local user="$1"
    local fqdn="$2"
    local parent_domain="$3"
    local server_names="$4"
    local has_ssl="$5"
    local cert_domain="$6"
    local server_ip="$7"
    local is_sub=0
    [ -n "$parent_domain" ] && is_sub=1

    # Web root
    local webroot
    if [ "$is_sub" = "1" ]; then
        local sub_name="${fqdn%%.*}"
        if [ -d "/home/${user}/domains/${fqdn}/public_html" ]; then
            webroot="/home/${user}/domains/${fqdn}/public_html"
        else
            webroot="/home/${user}/domains/${parent_domain}/public_html/${sub_name}"
        fi
    else
        webroot="/home/${user}/domains/${fqdn}/public_html"
    fi

    local access_log="/var/log/nginx/domains/${fqdn}.log"
    local bytes_log="/var/log/nginx/domains/${fqdn}.bytes"
    local error_log="/var/log/nginx/domains/${fqdn}.error.log"

    local ssl_cert="${DA_DATA_DIR}/${user}/domains/${cert_domain}.cert.combined"
    local ssl_key="${DA_DATA_DIR}/${user}/domains/${cert_domain}.key"

    # Mail autoconfig: chỉ cho main domain
    local mail_loc=""
    if [ "$is_sub" = "0" ]; then
        mail_loc='
    location = "/.well-known/autoconfig/mail/config-v1.1.xml" {
        proxy_pass http://unix:/usr/local/directadmin/shared/internal.sock;
        proxy_set_header X-Forwarded-For  $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Host $host;
    }
'
    fi

    cat << CONFEOF
# ============================================================
# AUTO-GENERATED by da_to_openresty.sh
# User     : ${user}
# Domain   : ${fqdn}$([ -n "$parent_domain" ] && echo " (subdomain of ${parent_domain})" || echo "")
# Generated: $(date '+%Y-%m-%d %H:%M:%S')
# DO NOT EDIT — regenerated on each DA event
# ============================================================

# ── HTTP ─────────────────────────────────────────────────────
server {
    listen 0.0.0.0:80;

    server_name ${server_names};

    access_log ${access_log} antibot_fmt;
    access_log ${bytes_log} bytes;
    error_log  ${error_log};

    root  "${webroot}";
    index index.php index.html index.htm;

    set \$antibot_debug "0";
    # Lua (core/proxy_origin.lua) ghi de bang IP khach khi request di qua
    # proxy da nhan dang (Cloudflare); Apache doc no qua X-Client-IP.
    set \$antibot_client_ip \$remote_addr;
    access_by_lua_block {
        require("antibot").run()
    }
    log_by_lua_block { require("antibot").log() }
    header_filter_by_lua_block {
        -- Attack 3 beacon injection — two-phase content-type isolation.
        -- Phase 1 (access): trigger.lua sets inject_candidate based on request Accept header.
        -- Phase 2 (here):   confirm using ACTUAL response Content-Type from Apache.
        -- Only when both conditions are true do we set browser_needed and clear Content-Length.
        -- This guarantees CSS/JS/image responses are NEVER modified.
        local ctx = ngx.ctx.antibot
        if not ctx or not ctx.inject_candidate then return end
        local ct = ngx.header["Content-Type"] or ""
        if not ct:find("text/html", 1, true) then return end
        ctx.browser_needed        = true
        ngx.header.content_length = nil
    }
    body_filter_by_lua_block {
        require("antibot.detection.browser.inject").filter()
    }

$(antibot_locations)
$(static_fastpath http)
${mail_loc}
    location / {
        proxy_buffering off;
        proxy_pass      http://${APACHE_HTTP};
        proxy_set_header X-Client-IP       \$antibot_client_ip;
        proxy_set_header X-Accel-Internal  /nginx_static_files;
        proxy_set_header Host              \$host;
        proxy_set_header X-Forwarded-For   \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Host  \$host;
        proxy_set_header X-Forwarded-Port  \$server_port;
        proxy_hide_header Upgrade;
    }

    location ^~ /nginx_static_files/ {
        alias    "${webroot}/";
        internal;
    }

    include /etc/nginx/webapps.conf;
}
CONFEOF

    # HTTPS block — sinh khi ssl=1/on/yes VÀ cert tồn tại
    if is_ssl_on "$has_ssl" && has_ssl_cert "$user" "$cert_domain"; then
        cat << HTTPSEOF

# ── HTTPS ────────────────────────────────────────────────────
server {
    listen 0.0.0.0:443 ssl;
    http2  on;

    server_name ${server_names};

    ssl_certificate     ${ssl_cert};
    ssl_certificate_key ${ssl_key};
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;
    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 10m;

    access_log ${access_log} antibot_fmt;
    access_log ${bytes_log} bytes;
    error_log  ${error_log};

    root  "${webroot}";
    index index.php index.html index.htm;

    # ssl_client_hello_by_lua_block BẮT BUỘC phải có ở ĐÂY (mọi per-domain block).
    #
    # Ngữ nghĩa thật của OpenResty (xác minh bằng sự cố production 2026-07-31):
    #   1. Callback được VŨ TRANG ở tầng listen socket khi BẤT KỲ server nào khai báo.
    #   2. ClientHello đến → OpenResty phân giải SNI TRƯỚC, rồi tìm directive
    #      trong CHÍNH server block khớp SNI.
    #   3. Server đó không khai báo → [alert] "no ssl_client_hello_by_lua* defined
    #      in server <name>" → HUỶ BẮT TAY → client nhận ERR_SSL_PROTOCOL_ERROR.
    #
    # → Quy tắc: HOẶC mọi server đều khai báo, HOẶC không server nào khai báo.
    #   Nửa vời = sập HTTPS của đúng những domain thiếu.
    #
    # ĐẶC BIỆT NGUY HIỂM vì DA hook (ssl_save_post/domain_create) tự regenerate
    # từng domain: nếu generator bỏ directive này trong khi các domain khác vẫn
    # còn → domain vừa regenerate sập HTTPS ngay lập tức, âm thầm.
    #
    # (Commit fcee9fc đã gỡ nhầm khối này dựa trên suy luận sai rằng nó là "config
    #  chết"; sự cố aramex.vn chứng minh ngược lại. Đừng gỡ lại.)
    ssl_client_hello_by_lua_block {
        require("antibot.transport.tls.ja3").capture()
    }
    # ssl_certificate_by_lua_block chạy SAU khi SNI đã phân giải (mục đích của nó
    # là chọn cert theo SNI) — per-domain là đúng chỗ.
    ssl_certificate_by_lua_block {
        require("antibot.transport.tls.ja3s").capture()
    }

    set \$antibot_debug "0";
    # Lua (core/proxy_origin.lua) ghi de bang IP khach khi request di qua
    # proxy da nhan dang (Cloudflare); Apache doc no qua X-Client-IP.
    set \$antibot_client_ip \$remote_addr;
    access_by_lua_block {
        require("antibot").run()
    }
    log_by_lua_block { require("antibot").log() }
    header_filter_by_lua_block {
        -- Attack 3 beacon injection — two-phase content-type isolation.
        -- Phase 1 (access): trigger.lua sets inject_candidate based on request Accept header.
        -- Phase 2 (here):   confirm using ACTUAL response Content-Type from Apache.
        -- Only when both conditions are true do we set browser_needed and clear Content-Length.
        -- This guarantees CSS/JS/image responses are NEVER modified.
        local ctx = ngx.ctx.antibot
        if not ctx or not ctx.inject_candidate then return end
        local ct = ngx.header["Content-Type"] or ""
        if not ct:find("text/html", 1, true) then return end
        ctx.browser_needed        = true
        ngx.header.content_length = nil
    }
    body_filter_by_lua_block {
        require("antibot.detection.browser.inject").filter()
    }

$(antibot_locations)
$(static_fastpath https)
${mail_loc}
    location / {
        proxy_buffering       off;
        proxy_ssl_server_name on;
        proxy_ssl_name        \$host;
        proxy_ssl_verify      off;
        proxy_pass            https://${APACHE_HTTPS};
        proxy_set_header      X-Client-IP       \$antibot_client_ip;
        proxy_set_header      X-Accel-Internal  /nginx_static_files;
        proxy_set_header      Host              \$host;
        proxy_set_header      X-Forwarded-For   \$proxy_add_x_forwarded_for;
        proxy_set_header      X-Forwarded-Proto https;
        proxy_set_header      X-Forwarded-Host  \$host;
        proxy_set_header      X-Forwarded-Port  \$server_port;
        proxy_hide_header     Upgrade;
    }

    location ^~ /nginx_static_files/ {
        alias    "${webroot}/";
        internal;
    }

    include /etc/nginx/webapps.ssl.conf;
}
HTTPSEOF
    elif is_ssl_on "$has_ssl"; then
        warn "  SSL flag set but cert not found: ${DA_DATA_DIR}/${user}/domains/${cert_domain}.cert.combined"
    fi

    # ── WEBMAIL: mail.<domain> → redirect ve Roundcube tren hostname ─────
    #
    # GIU NGUYEN co che mac dinh cua DirectAdmin (redirect, khong phuc vu
    # Roundcube truc tiep duoi mail.<domain>). Ly do phai tu sinh block:
    # DA xu ly mail.<domain> bang "vhost mac dinh cua Apache" + rewrite ke
    # thua qua `RewriteOptions inherit` (token USE_HOSTNAME_FOR_ALIAS trong
    # virtual_host2.conf). Nhung OpenResty dung TRUOC Apache, nen hostname
    # khong khop server_name nao se roi vao default_server trong default.conf
    # — noi dang `return 444` (dong ket noi, khong tra byte HTTP nao). Request
    # KHONG BAO GIO toi duoc Apache de rewrite cua DA duoc chay.
    #
    # CHI `mail.` — KHONG co `webmail.`: letsencrypt_list mac dinh la
    # www:mail:ftp:pop:smtp, va dns_a.conf mac dinh khong sinh ban ghi A cho
    # `webmail`. Khai bao webmail.<domain> se hong ca hai dau: hostname khong
    # phan giai, va cert khong phu ten do → canh bao SSL.
    # Muon them `webmail` thi phai lam DU 3 buoc, dung thu tu:
    #   echo "webmail=|IP|" >> /usr/local/directadmin/data/templates/custom/dns_a.conf
    #   da config-set letsencrypt_list www:mail:ftp:pop:smtp:webmail
    #   cap lai cert cho tung domain
    # rồi mới them vao server_name.
    if [ "$is_sub" = "0" ]; then
        local srv_host
        srv_host=$(hostname -f)

        cat << MAILEOF

# ── WEBMAIL redirect (mail.${fqdn}) ──────────────────────────
server {
    listen 0.0.0.0:80;
    server_name mail.${fqdn};
    access_log off;

    # BAT BUOC: mail.<domain> nam trong letsencrypt_list nen LE validate
    # http-01 tren CHINH hostname nay. Redirect vo dieu kien o day = cert
    # khong the gia han sau 90 ngay, va trieu chung xuat hien dung luc
    # khong ai nho da sua gi. Token nam o thu muc chung cua DA — xem chu
    # thich trong static_fastpath().
    location ^~ /.well-known/acme-challenge/ {
        access_by_lua_block { return; }
        access_log   off;
        root         /var/www/html;
        default_type text/plain;
        try_files    \$uri =404;
    }

    location / {
        return 301 https://${srv_host}/roundcube/;
    }
}
MAILEOF

        # Block 443 CHI sinh khi cert THUC SU phu mail.<domain>.
        # Sinh block voi cert sai ten con te hon khong sinh: trinh duyet van
        # canh bao, ma nhin config lai tuong da xong roi di tim cho khac.
        # Chap nhan CA HAI dang SAN:
        #   DNS:mail.<domain>   — fallback http-01 cua DA
        #   DNS:*.<domain>      — wildcard dns-01, la duong DA THU TRUOC khi
        #                         zone nam local. Thieu nhanh nay se bo qua
        #                         oan hang loat domain.
        if has_ssl_cert "$user" "$cert_domain" && \
           openssl x509 -in "$ssl_cert" -noout -text 2>/dev/null \
             | grep -qE "DNS:(mail\.|\*\.)${fqdn//./\\.}"; then
            cat << MAILSSLEOF
server {
    listen 0.0.0.0:443 ssl;
    http2 on;
    server_name mail.${fqdn};

    ssl_certificate     ${ssl_cert};
    ssl_certificate_key ${ssl_key};
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;
    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 10m;

    # Bat buoc, dung quy tac "HOAC moi server deu khai bao, HOAC khong server
    # nao" — xem chu thich dai trong block HTTPS o tren (su co aramex.vn).
    ssl_client_hello_by_lua_block {
        require("antibot.transport.tls.ja3").capture()
    }
    ssl_certificate_by_lua_block {
        require("antibot.transport.tls.ja3s").capture()
    }

    # CHI redirect — khong proxy, khong docroot, khong chay AntiBot.
    access_log off;
    return 301 https://${srv_host}/roundcube/;
}
MAILSSLEOF
        else
            warn "  mail.${fqdn}: cert chua phu SAN mail. — bo qua block 443"
        fi
    fi
}


# ── Write file hoặc dry-run ───────────────────────────────────
write_conf() {
    local user="$1" filename="$2" content="$3"
    local out_dir="${OR_USER_DIR}/${user}/domains"
    local out_file="${out_dir}/${filename}.conf"

    if $DRY_RUN; then
        ok "  [dry] → ${out_file}"
        return 0
    fi

    mkdir -p "$out_dir"
    printf '%s\n' "$content" > "$out_file"
    ok "  → ${out_file}"
}

# ── Process 1 domain ──────────────────────────────────────────
process_domain() {
    local user="$1" domain="$2" server_ip="$3"

    local domain_conf="${DA_DATA_DIR}/${user}/domains/${domain}.conf"
    [ -f "$domain_conf" ] || { warn "  domain.conf not found: $domain_conf"; return 1; }

    local has_ssl
    has_ssl=$(da_get "$domain_conf" "ssl" "0")
    is_ssl_on "$has_ssl" && has_ssl="1" || has_ssl="0"

    # ── Pointers ──────────────────────────────────────────────
    local pointers=()
    while IFS= read -r p; do
        [ -n "$p" ] && pointers+=("$p")
    done < <(get_pointers "$user" "$domain")

    # server_name = domain + www.domain + pointers + www.pointers
    local server_names="${domain} www.${domain}"
    for ptr in "${pointers[@]}"; do
        server_names="${server_names} ${ptr} www.${ptr}"
    done

    info "  domain: ${domain} (ssl=${has_ssl})"
    [ ${#pointers[@]} -gt 0 ] && \
        info "    pointers (added to server_name): ${pointers[*]}"

    # ── Main domain conf ──────────────────────────────────────
    local content
    content=$(generate_conf "$user" "$domain" "" \
                             "$server_names" "$has_ssl" "$domain" "$server_ip")
    write_conf "$user" "$domain" "$content"

    # ── Subdomains ────────────────────────────────────────────
    while IFS= read -r sub; do
        [ -z "$sub" ] && continue

        local fqdn="${sub}.${domain}"

        if [ -n "$FILTER_DOMAIN" ] && \
           [ "$FILTER_DOMAIN" != "$fqdn" ] && \
           [ "$FILTER_DOMAIN" != "$domain" ]; then
            continue
        fi

        local sub_ssl="0"
        local sub_cert_domain="$domain"
        if [ "$has_ssl" = "1" ]; then
            sub_ssl="1"
            if has_ssl_cert "$user" "$fqdn"; then
                sub_cert_domain="$fqdn"
                info "    subdomain: ${fqdn} (ssl, cert riêng)"
            else
                info "    subdomain: ${fqdn} (ssl, cert từ ${domain})"
            fi
        else
            info "    subdomain: ${fqdn} (no ssl)"
        fi

        local sub_content
        sub_content=$(generate_conf "$user" "$fqdn" "$domain" \
                                    "$fqdn" "$sub_ssl" "$sub_cert_domain" "$server_ip")
        write_conf "$user" "$fqdn" "$sub_content"

    done < <(get_subdomains "$user" "$domain")
}

# ── Process 1 user ────────────────────────────────────────────
process_user() {
    local user="$1"
    local domains_list="${DA_DATA_DIR}/${user}/domains.list"
    [ -f "$domains_list" ] || { warn "  domains.list not found: $domains_list"; return 1; }

    local server_ip
    server_ip=$(get_user_ip "$user")
    info "User: ${user} (ip=${server_ip})"

    # Xóa conf cũ trước khi generate mới
    # Tránh conf domain đã xóa còn sót lại gây conflict
    # `rm -f` chi an toan khi vong lap ben duoi sinh lai TOAN BO domain cua user.
    # Voi FILTER_DOMAIN, vong lap `continue` qua moi domain khong khop — don truoc
    # roi khong sinh lai = cac domain khac cua user BIEN MAT khoi nginx, va
    # `--reconcile` se reload dung cau hinh khuyet do.
    #   khong tham so  → don (sinh lai het)
    #   --user X       → don (van duyet tron domains.list cua X)
    #   --domain Y     → KHONG don (chi sinh lai Y)
    # Xoa domain/subdomain da co duong rieng: hook `*_destroy_post` goi --remove.
    if ! $DRY_RUN && [ -z "$FILTER_DOMAIN" ]; then
        local clean_dir="${OR_USER_DIR}/${user}/domains"
        if [ -d "$clean_dir" ]; then
            rm -f "${clean_dir}"/*.conf
            info "  Cleaned old confs: ${clean_dir}/*.conf"
        fi
    fi

    while IFS= read -r domain || [ -n "$domain" ]; do
        domain="${domain// /}"
        [ -z "$domain" ] && continue

        if [ -n "$FILTER_DOMAIN" ] && \
           [ "$FILTER_DOMAIN" != "$domain" ] && \
           [[ "$FILTER_DOMAIN" != *".${domain}" ]]; then
            continue
        fi

        process_domain "$user" "$domain" "$server_ip"
    done < "$domains_list"
}

# ── Remove conf ───────────────────────────────────────────────
remove_conf() {
    local user="$1" domain="${2:-}"
    if [ -n "$domain" ]; then
        local base="${OR_USER_DIR}/${user}/domains"
        [ -f "${base}/${domain}.conf" ] && \
            rm -f "${base}/${domain}.conf" && ok "Removed: ${domain}.conf"
        for sf in "${base}/"*".${domain}.conf"; do
            [ -f "$sf" ] && rm -f "$sf" && ok "Removed: $(basename "$sf")"
        done
    else
        local d="${OR_USER_DIR}/${user}"
        [ -d "$d" ] && rm -rf "$d" && ok "Removed user dir: $d"
    fi
}

# ── Import known good bots vào Redis ─────────────────────────
import_goodbots() {
    local REDIS_CLI
    REDIS_CLI=$(command -v redis-cli) || { fail "redis-cli not found"; return 1; }

    info "Importing known good bots into Redis goodbot:dns:* ..."

    declare -A BOTS=(
        # Google
        ["googlebot"]="googlebot.com,google.com"
        ["googlebot-image"]="googlebot.com,google.com"
        ["googlebot-video"]="googlebot.com,google.com"
        ["googleother"]="googlebot.com,google.com"
        ["adsbot-google"]="google.com"
        ["adsbot-google-mobile"]="google.com"
        ["apis-google"]="google.com"
        ["google-agent"]="google.com"
        ["google-site-verifier"]="googleusercontent.com,google.com"
        # Microsoft Bing
        ["bingbot"]="search.msn.com"
        # Facebook / Meta
        ["facebookexternalhit"]="tfbnw.net,facebook.com"
        ["facebot"]="tfbnw.net,facebook.com"
        # Apple
        ["applebot"]="applebot.apple.com"
        ["applebot-extended"]="applebot.apple.com"
    )

    for bot in "${!BOTS[@]}"; do
        local suffixes="${BOTS[$bot]}"
        $REDIS_CLI SET "goodbot:dns:${bot}" "$suffixes" > /dev/null
        ok "  goodbot:dns:${bot} = ${suffixes}"
    done

    info "Done. Total: ${#BOTS[@]} bots imported."
}

# ── Install DA event hooks ────────────────────────────────────
install_hooks() {
    local hook_dir="/usr/local/directadmin/scripts/custom"
    mkdir -p "$hook_dir"

    # LƯU Ý: nhánh `*)` trong thân hook đã xử lý đúng mọi sự kiện "tạo/sửa"
    # (truyền --user/--domain rồi regenerate + nginx -t + reload), nên thêm một
    # hook chỉ là thêm tên vào mảng này.
    #
    # DANH SÁCH NÀY ĐÃ ĐỐI CHIẾU VỚI SỰ KIỆN THẬT của bản DA đang chạy, lấy từ
    # chính binary chứ không phải từ tài liệu hay trí nhớ:
    #     strings /usr/local/directadmin/directadmin \
    #       | grep -oE '\b[a-z][a-z_]+_(pre|post)\b' | sort -u
    #
    # Đo 2026-08-10 cho thấy BỐN hook đang cài KHÔNG tồn tại trong bản DA này —
    # `ssl_install_post`, `ssl_delete_post`, `letsencrypt_save_post`,
    # `acme_save_post`. Chúng đã nằm trên đĩa nhiều ngày và CHƯA TỪNG chạy một
    # lần nào. Đây chính là chế độ hỏng nguy hiểm nhất của kiểu liệt kê tên:
    # hook sai tên không báo lỗi, nó chỉ im lặng. Nhóm SSL thêm ngày 2026-08-04
    # để chữa lỗi "cert hết hạn âm thầm 90 ngày một lần" vì thế phần lớn là ảo —
    # chỉ `ssl_save_post` là thật. Xoá bốn file đó bằng tay trên server.
    local hooks=(
        # ── Trục chính ────────────────────────────────────────────────────
        # Config nginx của ta sinh ra từ CÙNG nguồn dữ liệu mà DA dùng để ghi
        # vhost Apache, nên thời điểm DA ghi lại httpd của một user chính là
        # thời điểm nginx cần sinh lại. Một hook này phủ tạo/sửa domain,
        # cài/gỡ SSL, thêm/xoá pointer, khoá/mở user.
        # KHÔNG dùng `all_post` (bản DA này CÓ sự kiện đó): nó bắn cả khi tạo
        # email, đổi mật khẩu FTP, sửa cron, tạo database, đăng nhập — mỗi lần
        # một lượt fork kèm sinh lại toàn bộ config, hoàn toàn vô ích.
        "user_httpd_write_post.sh"

        # ── Tạo ───────────────────────────────────────────────────────────
        "user_create_post.sh"
        "domain_create_post.sh"
        "subdomain_create_post.sh"
        "domain_pointer_create_post.sh"

        # ── Sửa ───────────────────────────────────────────────────────────
        # Nhóm này trước đây KHÔNG có hook nào: sửa user/domain trong DA không
        # hề sinh lại conf. `ip_change_post` là quan trọng nhất — đổi IP làm
        # sai cả `listen` lẫn `server_name`.
        "domain_change_post.sh"
        "domain_modify_post.sh"
        "user_modify_post.sh"
        "user_suspend_post.sh"
        "user_restore_post.sh"
        "ip_change_post.sh"

        # ── SSL ───────────────────────────────────────────────────────────
        "ssl_save_post.sh"
        "save_cert_post.sh"

        # ── Xoá: dùng `_post`, KHÔNG dùng `_pre` ──────────────────────────
        # `_pre` chạy TRƯỚC khi DA cập nhật danh sách nên conf sinh ra ở thời
        # điểm đó VẪN CÒN thứ vừa xoá — đúng lỗi thời điểm đã gặp với
        # domain_create_post. Cả bốn biến thể `_post` đều có trong danh sách
        # sự kiện thật, nên không còn lý do gì để dùng `_pre`.
        "user_destroy_post.sh"
        "domain_destroy_post.sh"
        "subdomain_destroy_post.sh"
        "domain_pointer_destroy_post.sh"
    )

    for hook in "${hooks[@]}"; do
        local hook_file="${hook_dir}/${hook}"
        if [ -f "$hook_file" ]; then
            grep -q "da_to_openresty" "$hook_file" 2>/dev/null && {
                ok "Hook already installed: $hook_file"; continue
            }
        else
            echo '#!/usr/bin/env bash' > "$hook_file"
        fi

        cat >> "$hook_file" << HOOKEOF

# ── AntiBot OpenResty sync ───────────────────────────────────
_ANTIBOT_SCRIPT="${SCRIPT_PATH}"
_ANTIBOT_LOG="/var/log/antibot_sync.log"
_ts() { date '+%Y-%m-%d %H:%M:%S'; }
{
  echo "[\$(_ts)] Hook: ${hook} user=\${username:-} domain=\${domain:-}"
  case "${hook}" in
    user_destroy_pre.sh|user_destroy_post.sh)
      bash "\$_ANTIBOT_SCRIPT" --user "\${username}" --remove --quiet
      ;;
    domain_destroy_pre.sh|domain_destroy_post.sh)
      bash "\$_ANTIBOT_SCRIPT" --user "\${username}" \
           --domain "\${domain}" --remove --quiet
      ;;
    subdomain_destroy_pre.sh|subdomain_destroy_post.sh)
      bash "\$_ANTIBOT_SCRIPT" --user "\${username}" \
           --domain "\${subdomain}.\${domain}" --remove --quiet
      ;;
    *)
      _ARGS="--quiet"
      [ -n "\${username:-}" ] && _ARGS="\$_ARGS --user \${username}"
      [ -n "\${domain:-}" ]   && _ARGS="\$_ARGS --domain \${domain}"
      bash "\$_ANTIBOT_SCRIPT" \$_ARGS
      ;;
  esac
  echo "[\$(_ts)] Hook done exit=\$?"
} >> "\$_ANTIBOT_LOG" 2>&1
HOOKEOF

        chmod +x "$hook_file"
        ok "Hook installed: $hook_file"
    done

    # ── Lưới đỡ định kỳ ──────────────────────────────────────────────────
    # Cài KÈM hook, không để người vận hành thêm tay, vì file cron nằm NGOÀI
    # git — `git pull` không mang nó sang server. Đã dính đúng cái bẫy đó với
    # deploy.sh: sửa trên máy dev rồi tưởng ba máy đều có.
    #
    # Vì sao vẫn cần nó dù danh sách hook đã đầy: bản DA này không có hook tổng
    # trong custom/, nên liệt kê tên là bắt buộc — mà liệt kê thì LUÔN thiếu
    # (bằng chứng: 4 tên chết + nhóm "sửa" trống trơn, phát hiện cùng một lượt
    # đối chiếu). Quan trọng hơn, nó vá cái lỗi mà không hook nào vá được:
    # conf ĐÃ ghi ra đĩa nhưng `nginx -t` trượt tạm thời (cert chưa kịp có mặt,
    # hoặc một domain khác đang hỏng) ⇒ không reload, và KHÔNG có gì thử lại.
    # Đó chính là triệu chứng "file config sinh ra rồi mà domain vẫn không chạy".
    #
    # Tên file KHÔNG được chứa dấu chấm — cron bỏ qua im lặng. Và /etc/cron.d
    # bắt buộc có trường user, khác với `crontab -e`.
    local cron_file="/etc/cron.d/antibot-reconcile"
    cat > "$cron_file" << CRONEOF
# AntiBot — luoi do reload. Sinh boi: da_to_openresty.sh --install-hooks
# Moi phut chi ton MOT lenh \`find\` tren conf/user; chi test+reload khi that su
# co conf moi hon moc /var/run/antibot_reload.stamp.
# --quiet nen log chi co dong khi CO LOI.
* * * * * root ${SCRIPT_PATH} --reconcile --quiet >> /var/log/antibot_sync.log 2>&1
CRONEOF
    chmod 644 "$cron_file"
    ok "Cron installed: $cron_file"
}

# ── Test cú pháp + reload ────────────────────────────────────
# Tách thành hàm vì nhánh `--remove` trước đây `exit 0` NGAY sau khi xoá file,
# không bao giờ chạm tới khối reload ở cuối MAIN. Hệ quả: xoá user/domain thì
# conf biến mất khỏi đĩa nhưng nginx VẪN phục vụ cấu hình cũ trong bộ nhớ cho
# tới khi có người reload tay — domain đã xoá vẫn chạy, vẫn proxy về webroot cũ,
# mà webroot đó có thể đã được cấp lại cho user khác.
test_and_reload() {
    local out
    if ! out=$("$OR_BIN" -t 2>&1); then
        fail "Syntax FAILED — KHONG reload:"
        echo "$out" >&2
        return 1
    fi
    $QUIET || { echo "$out"; ok "Syntax OK"; }

    if "$OR_BIN" -s reload 2>/dev/null; then
        ok "OpenResty reloaded"
        # Chỉ đóng mốc khi reload THÀNH CÔNG. Trượt thì mốc giữ nguyên ⇒ phút
        # sau reconcile thử lại, cho tới khi được.
        touch "$STAMP_FILE" 2>/dev/null || true
        return 0
    fi
    warn "Reload failed — OpenResty co the chua chay"
    return 1
}

# ── Reconcile: đối chiếu đĩa với tiến trình đang chạy ────────
reconcile() {
    # `-o -type d` là BẮT BUỘC, không phải cho chắc. Chỉ soi `*.conf` thì XOÁ một
    # conf sẽ lọt lưới: file đã biến mất nên không còn gì để "mới hơn mốc". Xoá
    # file làm đổi mtime của THƯ MỤC chứa nó, nên bắt thư mục mới phủ được cả ba
    # ca thêm / sửa / xoá. Đã kiểm bằng thực nghiệm 2026-08-10.
    if [ -f "$STAMP_FILE" ] && \
       [ -z "$(find "$OR_USER_DIR" \( -name '*.conf' -o -type d \) -newer "$STAMP_FILE" -print -quit 2>/dev/null)" ]; then
        return 0
    fi
    info "Reconcile: co conf moi hon moc — test + reload"
    test_and_reload
}

# ── HAIRPIN NAT ───────────────────────────────────────────────
# May nam sau NAT 1-1 thuong KHONG tu ket noi duoc toi IP public cua chinh no
# (thiet bi bien khong ho tro hairpin). Nginx, conf, DNS deu dung — nhung
# DirectAdmin kiem tra ACME bang cach TU FETCH tu chinh server, nen no chet:
#   letsencrypt.sh → "No domains pointing to this server..."
#   log DA co duration= la boi so tron cua 30 giay (timeout moi host)
#   curl http://<domain>/ TU SERVER → timeout ngay o "Trying <IP>:80"
#   NHUNG curl -H "Host: <domain>" http://127.0.0.1/ → 200
#
# CHI chay o lan chay DAY DU (khong co --domain). Hook DA luon goi kem --domain
# nen ham nay khong bao gio dung toi bang NAT trong van hanh thuong ngay.
# Mac dinh CHI CANH BAO. Ap rule can `--fix-hairpin <IP>` voi IP TRUNG IP script
# do duoc: may chu KHONG doc duoc bang NAT cua thiet bi bien, nen khong tu chung
# minh duoc IP public do la cua minh — DNS chi la ung vien, operator xac nhan.
#
# Pham vi rule: CHI TCP/80 (duong ACME http-01 ma DA tu fetch). DNAT moi giao
# thuc toi mot IP lay tu DNS se keo ca ket noi khong lien quan ve may nay neu
# DNS sai/cu. Can them cong khac thi mo rong CO CHU DICH, khong mac dinh.
HAIRPIN_PORT=80

# Do KET NOI TCP thuan qua /dev/tcp cua bash: khong di qua proxy moi truong
# (curl doc http_proxy), va khong lan "HTTP cham" (curl 28 sau khi da noi) voi
# "khong noi duoc". Ket noi duoc = goi tin DA quay ve may nay.
hairpin_tcp_ok() {
    timeout 5 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$1" "$2" 2>/dev/null
}

hairpin_is_public() {
    case "$1" in
        0.*|10.*|127.*|169.254.*|192.168.*|192.0.2.*|198.51.100.*|203.0.113.*|198.1[89].*|22[4-9].*|23[0-9].*|24[0-9].*|25[0-5].*) return 1 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 1 ;;
        100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 1 ;;
    esac
    return 0
}

hairpin_resolve() {
    dig +short +time=3 +tries=1 "$1" A "@$2" 2>/dev/null \
        | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$' | sort -u
}

# Ghi rule vao csfpre.sh; tra 0 CHI KHI dong rule thuc su nam trong file.
hairpin_persist() {
    local line=$1 f=/etc/csf/csfpre.sh legacy guarded
    legacy=${line/ -p tcp/}; legacy=${legacy/ --dport 80/}
    guarded="${line/ -A OUTPUT / -C OUTPUT } 2>/dev/null || $line # antibot-hairpin"
    [ -d /etc/csf ] || { fail "Hairpin: /etc/csf missing; live rule is not persistent"; return 1; }
    [ -f "$f" ] || printf '#!/bin/sh\n' > "$f" || { fail "Hairpin: cannot create $f"; return 1; }
    # Bo luat cu cua dung cap IP nay (khop nguyen dong), them dong moi neu chua co.
    # awk bu dau xuong dong cuoi file; cat > giu nguyen quyen/chu so huu cua file.
    { awk -v a="$line" -v b="$legacy" '$0 != a && $0 != b' "$f" > "$f.new" &&
      { grep -qxF -- "$guarded" "$f.new" || printf '%s\n' "$guarded" >> "$f.new"; } &&
      cat "$f.new" > "$f" && chmod u+x "$f"; } || {
        rm -f "$f.new"; fail "Hairpin: persistence failed"; return 1; }
    rm -f "$f.new"
    ok "Hairpin: persisted idempotent rule"
}

hairpin_skip() {
    ! $DO_FIX_HAIRPIN || $DRY_RUN
}

# Khong lam tiep duoc. Chi kiem tra → warn, tra 0; operator yeu cau sua → fail, tra 1.
hairpin_problem() {
    if hairpin_skip; then warn "Hairpin: $*"; return 0; fi
    fail "Hairpin: $*"; return 1
}

check_hairpin() {
    # Hook DA luon co --domain va khong bao gio co --fix-hairpin: im lang, tra 0.
    if [ -n "$FILTER_DOMAIN" ]; then
        hairpin_skip && return 0
        fail "Hairpin: --fix-hairpin needs a full run (without --domain)"; return 1
    fi
    command -v iptables >/dev/null 2>&1 || { hairpin_problem "required tool 'iptables' unavailable"; return $?; }
    command -v timeout  >/dev/null 2>&1 || { hairpin_problem "required tool 'timeout' unavailable"; return $?; }

    local localip pubip fqdn a1 a2
    # IP public lay tu DNS CONG KHAI cua hostname — KHONG dung api.ipify.org.
    # ipify tra ve IP DI RA (SNAT egress); voi NAT 1-1 thi IP VAO (DNAT inbound)
    # co the KHAC. Dung nham se tao rule khong bao gio khop, va trieu chung y het
    # nhu chua sua gi. Da xay ra that tren cloud168-123 (.100 vs .123).
    fqdn=$(hostname -f 2>/dev/null)
    command -v dig >/dev/null 2>&1 || { hairpin_problem "required tool 'dig' unavailable"; return $?; }
    a1=$(hairpin_resolve "$fqdn" 8.8.8.8)
    a2=$(hairpin_resolve "$fqdn" 1.1.1.1)
    [ -z "$a1" ] && { warn "Hairpin: khong phan giai duoc $fqdn — bo qua"; hairpin_skip; return $?; }
    # Nhieu A record hoac hai resolver lech nhau = chua biet IP nao la cua may
    # nay (round-robin, proxy, DNS dang doi). Khong doan.
    if [ "$(printf '%s\n' "$a1" | wc -l)" -ne 1 ] || [ "$a1" != "$a2" ]; then
        warn "Hairpin: A record cua $fqdn khong duy nhat/khong nhat quan (8.8.8.8: $(echo $a1); 1.1.1.1: $(echo $a2)) — bo qua"
        hairpin_skip; return $?
    fi
    pubip=$a1

    # IP public nam tren card mang → khong phai NAT → rule DNAT se sai, dung lai.
    if ip -4 addr show | awk -v ip="$pubip" '$1 == "inet" {split($2,a,"/"); if(a[1]==ip) found=1} END {exit !found}'; then
        info "Hairpin: public IP is local; no NAT repair needed"; return 0
    fi
    hairpin_is_public "$pubip" || { warn "Hairpin: $fqdn tro ve IP khong public ($pubip) — bo qua"; hairpin_skip; return $?; }

    # IP noi bo = dia chi nguon kernel THAT dung de di toi IP public, khong phai
    # dia chi dau tien tren card.
    localip=$(ip -4 route get "$pubip" 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)
    [ -z "$localip" ] && { hairpin_problem "cannot determine local source address"; return $?; }

    # Rule cu tro sai IP? Chinh la loi da mat nhieu thoi gian truy vet.
    local stale
    stale=$(iptables -t nat -S OUTPUT 2>/dev/null \
            | grep -E -- "--to-destination ${localip//./\\.}([[:space:]]|$)" | grep -v -- "-d ${pubip}/" || true)
    [ -n "$stale" ] && warn "Hairpin: co rule DNAT tro SAI IP (public that = ${pubip}):
${stale}"

    # Rule DNAT MOI giao thuc cua ban cu: bao ca o lan chi kiem tra, vi nhanh
    # "da thong" ben duoi thoat som va may da sua bang ban cu luon "thong".
    local broad=false
    if iptables -t nat -C OUTPUT -d "$pubip" -j DNAT --to-destination "$localip" 2>/dev/null; then
        broad=true
        warn "Hairpin: live legacy all-protocol DNAT still exists for $pubip -> $localip; review/remove it explicitly"
    fi

    local reachable=false
    hairpin_tcp_ok "$pubip" "$HAIRPIN_PORT" && reachable=true
    if $reachable && { ! $DO_FIX_HAIRPIN || $DRY_RUN; }; then return 0; fi

    if ! $DO_FIX_HAIRPIN || $DRY_RUN; then
        warn "Hairpin HONG: server khong mo duoc TCP toi ${pubip}:${HAIRPIN_PORT}."
        warn "  → ACME/letsencrypt se timeout va bao 'No domains pointing to this server'."
        warn "  → Neu ${pubip} DUNG la IP NAT cua may nay, chay lai voi:"
        warn "      --fix-hairpin ${pubip}   (DNAT TCP/${HAIRPIN_PORT} ${pubip} → ${localip})"
        hairpin_skip; return $?
    fi
    if $reachable && ! $broad && ! iptables -t nat -C OUTPUT -p tcp -d "$pubip" --dport "$HAIRPIN_PORT" -j DNAT --to-destination "$localip" 2>/dev/null; then
        info "Hairpin: reachable without managed rule; nothing to repair"; return 0
    fi
    if [ "$HAIRPIN_CONFIRM_IP" != "$pubip" ]; then
        fail "Hairpin: --fix-hairpin can IP xac nhan trung ${pubip} (nhan: '${HAIRPIN_CONFIRM_IP:-}') — khong ap rule"
        hairpin_skip; return $?
    fi
    # Dich DNAT phai thuc su phuc vu cong nay, neu khong rule chi doi kieu loi.
    hairpin_tcp_ok "$localip" "$HAIRPIN_PORT" || {
        fail "Hairpin: ${localip}:${HAIRPIN_PORT} khong nhan ket noi — khong ap rule"; hairpin_skip; return $?; }

    local spec=(-p tcp -d "$pubip" --dport "$HAIRPIN_PORT" -j DNAT --to-destination "$localip")
    local line="iptables -t nat -A OUTPUT ${spec[*]}"
    local added=false
    if $reachable && ! $broad && ! iptables -t nat -C OUTPUT "${spec[@]}" 2>/dev/null; then
        info "Hairpin: reachable without this rule; nothing to persist"; return 0
    fi
    if iptables -t nat -C OUTPUT "${spec[@]}" 2>/dev/null; then
        info "Hairpin: rule da ton tai"
    elif iptables -t nat -A OUTPUT "${spec[@]}"; then
        added=true
    else
        fail "Hairpin: ap rule that bai"; hairpin_skip; return $?
    fi

    # Nghiem thu TRUOC khi luu ben vung. Hong thi go DUNG rule lan chay nay tao.
    if ! hairpin_tcp_ok "$pubip" "$HAIRPIN_PORT"; then
        if $added; then
            iptables -t nat -D OUTPUT "${spec[@]}" \
                && warn "Hairpin: rule khong lam thong ket noi — da go lai" \
                || fail "Hairpin: rule khong lam thong VA go lai that bai: ${line}"
        else
            warn "Hairpin: rule co san nhung van chua thong — kiem tra thu cong"
        fi
        hairpin_skip; return $?
    fi
    ok "Hairpin: nghiem thu OK — DNAT TCP/${HAIRPIN_PORT} ${pubip} → ${localip}"
    # Rule cu dung truoc trong chain va bat goi tin truoc: phep do tren chua thu
    # rule TCP/80 moi. Sau khi go rule cu phai kiem lai.
    $broad && warn "Hairpin: acceptance was masked by the legacy all-protocol rule; re-run after removing it"
    hairpin_persist "$line"
}

# ═══════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════

$DO_RECONCILE && { reconcile; exit $?; }
# XOÁ PHẢI RELOAD. Trước đây dòng này `exit 0` ngay, bỏ qua hoàn toàn khối
# reload ở cuối file — xem chú thích test_and_reload.
$DO_REMOVE && { remove_conf "${FILTER_USER}" "${FILTER_DOMAIN:-}"; test_and_reload; exit $?; }
$INSTALL_HOOKS && { install_hooks; exit 0; }
$IMPORT_GOODBOTS && { import_goodbots; exit 0; }

$QUIET || {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "  DA → OpenResty AntiBot Config Builder  [v4.3.5]"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    [ -n "$FILTER_USER" ]   && echo "  Filter user  : $FILTER_USER"
    [ -n "$FILTER_DOMAIN" ] && echo "  Filter domain: $FILTER_DOMAIN"
    $DRY_RUN && echo "  Mode: DRY RUN" || echo "  Mode: WRITE"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""
}

check_hairpin || exit 1

USERS_OK=0; ERRORS=0

for user_dir in "${DA_DATA_DIR}"/*/; do
    [ -d "$user_dir" ]             || continue
    user=$(basename "$user_dir")
    [ -f "${user_dir}/user.conf" ] || continue
    [ -n "$FILTER_USER" ] && \
    [ "$FILTER_USER" != "$user" ]  && continue

    if process_user "$user"; then
        USERS_OK=$((USERS_OK + 1))
    else
        ERRORS=$((ERRORS + 1))
    fi
done

$QUIET || {
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    printf "  Users OK: %-3d | Errors: %d\n" "$USERS_OK" "$ERRORS"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
}

[ "$ERRORS" -gt 0 ] && { fail "Build errors — aborting"; exit 1; }
$DRY_RUN && { $QUIET || ok "Dry run complete"; exit 0; }

$QUIET || { echo ""; info "Testing OpenResty config syntax..."; echo ""; }

if test_and_reload; then
    exit 0
else
    $QUIET || echo "  Check: /usr/local/openresty/nginx/logs/error.log"
    # Conf ĐÃ nằm trên đĩa dù reload trượt. Cron `--reconcile` sẽ thử lại mỗi
    # phút cho tới khi `nginx -t` sạch, nên không cần thao tác tay.
    exit 1
fi
