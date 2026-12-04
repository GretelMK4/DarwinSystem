#!/usr/bin/env bash
# Set up a Darwin test server on a fresh Ubuntu or Debian machine.
#
#     git clone https://github.com/GretelMK4/DarwinSystem && cd DarwinSystem
#     sudo bash deploy/setup.sh
#
# What it installs (see docs/TESTSERVER.md for the full picture):
#   - a pretend website for an invented company, served by nginx on port 80
#     THROUGH Judith's front door (bait paths, the Spider, alert-only)
#   - two Hercules decoy farms on ports 8080-8081 and 8888-8889
#   - the tripwire kit: decoy files in /srv/darwin-share, a decoy sign-in page
#     on port 8000 and decoy ports 2222, 3389 and 5900
#   - the protected channel between them, on this machine only
#   - `darwin-report`, which prints what happened
#
# Everything runs as an unprivileged user called `darwin`. The script does not
# touch SSH, the firewall, or any existing website except nginx's stock
# "Welcome" page. Safe to run twice: keys and edited settings are kept.
# Research prototype. Read docs/TESTSERVER.md before leaving it running.
set -euo pipefail

CODE=/opt/darwin/DarwinSystem
STATE=/var/lib/darwin
SHARE=/srv/darwin-share
SITE=/var/www/darwin-site
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY=/usr/bin/python3
NO_SYSTEMD="${DARWIN_NO_SYSTEMD:-}"          # set to 1 to start the parts without systemd (for testing this script)
PUBLIC_PORTS="80 8080 8081 8888 8889 8000 2222 3389 5900"
LOCAL_PORTS="18000 18080 8091 8092"
SERVICES="darwin-frontdoor darwin-tripwire darwin-hercules-1 darwin-hercules-2"

say()  { printf '\n== %s\n' "$*"; }
fail() { printf '\nSTOPPED: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "run this with sudo:  sudo bash deploy/setup.sh"
command -v apt-get >/dev/null || fail "this script is for Ubuntu or Debian (apt). On Bluehost, rebuild the server with Ubuntu."
[ -f "$SRC/darwin/comms_net.py" ] || fail "this copy of DarwinSystem is missing darwin/comms_net.py; get the latest main branch."

say "Stopping any earlier Darwin services"
if [ -z "$NO_SYSTEMD" ]; then
    for s in $SERVICES; do systemctl stop "$s" 2>/dev/null || true; done
else
    pkill -u darwin -f "darwin\.(judith|tripwire|hercules)" 2>/dev/null || true
    sleep 1
fi

say "Checking that the ports are free"
busy=""
for p in $PUBLIC_PORTS $LOCAL_PORTS; do
    if ss -ltnH "sport = :$p" 2>/dev/null | grep -q . ; then
        owner="$(ss -ltnpH "sport = :$p" 2>/dev/null | grep -o 'users:(("[^"]*"' | head -1 | cut -d'"' -f2)"
        [ "$p" = 80 ] && [ "$owner" = nginx ] && continue
        [ "$p" = 18000 ] && [ "$owner" = nginx ] && continue
        busy="$busy $p(${owner:-in use})"
    fi
done
[ -z "$busy" ] || fail "these ports are already in use:$busy. Darwin needs them; stop whatever is using them and run this again."

say "Installing nginx and Python"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq nginx python3 python3-cryptography curl >/dev/null
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
    || fail "Python 3.10 or newer is needed; this system has $("$PY" --version 2>&1). Use Ubuntu 22.04 or newer."

say "Creating the darwin user and folders"
id darwin >/dev/null 2>&1 || useradd --system --home-dir "$STATE" --shell /usr/sbin/nologin darwin
install -d -o darwin -g darwin -m 0700 "$STATE"
install -d -o root -g root -m 0755 /opt/darwin "$SITE"
rm -rf "$CODE.new"
mkdir "$CODE.new"
( cd "$SRC" && tar --exclude=.git --exclude=results --exclude=__pycache__ --exclude=.pytest_cache -cf - . ) | tar -xf - -C "$CODE.new"
chown -R root:root "$CODE.new"
chmod -R go-w "$CODE.new"
rm -rf "$CODE"
mv "$CODE.new" "$CODE"

say "Writing the pretend website"
"$PY" "$CODE/deploy/make_site.py" "$SITE"

say "Making a small file share for the tripwire kit to watch"
if [ ! -d "$SHARE" ]; then
    install -d -o darwin -g darwin -m 0750 "$SHARE"
    for d in accounts staff backups; do
        install -d -o darwin -g darwin -m 0750 "$SHARE/$d"
        for n in 1 2 3 4 5 6; do
            head -c $((2000 + n * 700)) /dev/urandom | base64 > "$SHARE/$d/$d-record-$n.txt"
        done
    done
    chown -R darwin:darwin "$SHARE"
fi

as_darwin() { ( cd "$CODE" && runuser -u darwin -- env HOME="$STATE" PYTHONPATH="$CODE" PYTHONDONTWRITEBYTECODE=1 "$@" ); }

say "Making keys and settings"
as_darwin "$PY" deploy/configure.py "$STATE" "$SHARE"

say "Planting the decoy files"
as_darwin "$PY" -m darwin.tripwire plant "$STATE/tripwire" | tail -3

say "Configuring nginx"
cat > /etc/nginx/sites-available/darwin <<'NGINX'
# Written by DarwinSystem deploy/setup.sh.
# Visitors -> nginx (port 80) -> Judith's front door (18080) -> the pretend site (nginx again, 18000).
log_format darwin '$remote_addr - - [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"';
server {
    listen 80 default_server;
    __IPV6__
    server_name _;
    server_tokens off;
    client_max_body_size 1m;
    access_log /var/log/nginx/darwin-site.access.log darwin;
    location / {
        proxy_pass http://127.0.0.1:18080;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;      # the visitor's address, never one the visitor claims
        proxy_connect_timeout 5s;
        proxy_read_timeout 30s;
    }
}
server {
    listen 127.0.0.1:18000;
    server_tokens off;
    access_log off;
    root /var/www/darwin-site;
    index index.html;
    location / { try_files $uri $uri/ =404; }
}
NGINX
if [ -f /proc/net/if_inet6 ]; then            # only listen on IPv6 where the machine has it
    sed -i 's/__IPV6__/listen [::]:80 default_server;/' /etc/nginx/sites-available/darwin
else
    sed -i '/__IPV6__/d' /etc/nginx/sites-available/darwin
fi
if [ -L /etc/nginx/sites-enabled/default ]; then
    rm /etc/nginx/sites-enabled/default        # nginx's stock "Welcome" page; the file in sites-available is kept
fi
ln -sf /etc/nginx/sites-available/darwin /etc/nginx/sites-enabled/darwin
nginx -t 2>&1 | tail -2 || fail "nginx did not accept the configuration. Another site on this server may also claim port 80."

say "Keeping the logs from growing without limit (30 days kept)"
cat > /etc/logrotate.d/darwin <<LOGROTATE
$STATE/*/*.jsonl /var/log/nginx/darwin-site.access.log {
    daily
    rotate 30
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
    su root root
}
LOGROTATE

unit() {   # name, description, module and arguments
    cat > "/etc/systemd/system/$1.service" <<UNIT
[Unit]
Description=Darwin System: $2
After=network-online.target nginx.service
Wants=network-online.target

[Service]
User=darwin
Group=darwin
WorkingDirectory=$CODE
Environment=PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=$STATE
ExecStart=$PY -m $3
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$STATE $SHARE
MemoryMax=400M
TasksMax=800

[Install]
WantedBy=multi-user.target
UNIT
}

say "Starting everything"
unit darwin-frontdoor  "Judith's front door"  "darwin.judith.frontdoor run $STATE/frontdoor"
unit darwin-tripwire   "tripwire kit"         "darwin.tripwire run $STATE/tripwire"
unit darwin-hercules-1 "Hercules decoy farm 1" "darwin.hercules.run run $STATE/hercules-1"
unit darwin-hercules-2 "Hercules decoy farm 2" "darwin.hercules.run run $STATE/hercules-2"
install -m 0755 "$CODE/deploy/report.py" /usr/local/bin/darwin-report
if [ -z "$NO_SYSTEMD" ]; then
    systemctl daemon-reload
    systemctl enable -q nginx
    systemctl restart nginx
    for s in $SERVICES; do systemctl enable -q "$s"; systemctl restart "$s"; done
else
    nginx -s reload >/dev/null 2>&1 || nginx >/dev/null 2>&1
    for s in $SERVICES; do
        cmd="$(grep '^ExecStart=' "/etc/systemd/system/$s.service" | cut -d= -f2-)"
        ( cd "$CODE" && runuser -u darwin -- env HOME="$STATE" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
            nohup $cmd > "$STATE/$s.out" 2>&1 & ) >/dev/null 2>&1
    done
fi

say "Checking that it works"
ok=1
check() {   # description, command...
    local what="$1"; shift
    if "$@" >/dev/null 2>&1; then printf '  ok     %s\n' "$what"; else printf '  FAILED %s\n' "$what"; ok=0; fi
}
for i in $(seq 1 20); do curl -fsS -o /dev/null http://127.0.0.1/ 2>/dev/null && break; sleep 1; done
check "the pretend website answers on port 80"               sh -c 'curl -fsS http://127.0.0.1/ | grep -q "Ostrelby Supply"'
check "a catalogue page comes through the front door"        sh -c 'curl -fsS http://127.0.0.1/catalog/item-7.html | grep -q "Part number"'
check "a missing page is still a 404"                        sh -c '[ "$(curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1/no-such-page)" = 404 ]'
check "Judith answers the bait path /backup/"                sh -c 'curl -fsS http://127.0.0.1/backup/ | grep -q "Index of /backup/"'
check "Judith answers the AI gateway bait at /api/mcp"       sh -c 'curl -fsS http://127.0.0.1/api/mcp | grep -q "gateway-admin"'
check "Hercules farm 1 answers on 8080"                      curl -fsS -m 8 -o /dev/null http://127.0.0.1:8080/
check "Hercules farm 2 answers on 8888"                      curl -fsS -m 8 -o /dev/null http://127.0.0.1:8888/
check "the kit's decoy sign-in page answers on 8000"         sh -c 'curl -fsS http://127.0.0.1:8000/login | grep -q "Ostrelby Staff Portal"'
check "the pretend site is not reachable around the front door" sh -c '! curl -fsS -m 3 -o /dev/null "http://$(hostname -I | cut -d" " -f1):18000/"'
sleep 4
check "the front door hears both decoy farms on the channel" sh -c "grep -q 'Decoy sites approved' $STATE/frontdoor/alerts.jsonl"
check "decoy files are planted"                              sh -c "[ \"\$(runuser -u darwin -- env HOME=$STATE sh -c 'cd $CODE && $PY -m darwin.tripwire status $STATE/tripwire' | grep -c intact)\" -ge 8 ]"
if [ -z "$NO_SYSTEMD" ]; then
    for s in nginx $SERVICES; do check "service $s is running" systemctl is-active -q "$s"; done
fi

echo
if [ "$ok" = 1 ]; then
    echo "Darwin test server is running."
else
    echo "Some checks FAILED. Look at:  journalctl -u darwin-frontdoor -u darwin-tripwire -u darwin-hercules-1 -u darwin-hercules-2 -n 60"
fi
cat <<DONE

Public ports now answering: $PUBLIC_PORTS
See what happened:    sudo darwin-report          (last 24 hours; safe to paste into a chat)
Watch it live:        sudo journalctl -f -u darwin-frontdoor -u darwin-tripwire
Stop everything:      sudo bash $CODE/deploy/uninstall.sh
Settings and logs:    $STATE     Guide: $CODE/docs/TESTSERVER.md
DONE
if sshd -T 2>/dev/null | grep -qi '^passwordauthentication yes'; then
    cat <<'WARN'

NOTE: this server accepts SSH logins by password. Internet scanners will be guessing
passwords on it all day (they do this to every server). Use a long random root
password, or better, switch to SSH keys in your hosting control panel.
WARN
fi
[ "$ok" = 1 ]
