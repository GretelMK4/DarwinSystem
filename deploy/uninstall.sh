#!/usr/bin/env bash
# Stop the Darwin test server. Logs and keys are kept unless you add --purge.
#
#     sudo bash deploy/uninstall.sh            stop and disable everything, keep the data
#     sudo bash deploy/uninstall.sh --purge    also delete the data, the code and the darwin user
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run this with sudo" >&2; exit 1; }
for s in darwin-frontdoor darwin-tripwire darwin-hercules-1 darwin-hercules-2; do
    systemctl disable --now "$s" 2>/dev/null || true
    rm -f "/etc/systemd/system/$s.service"
done
pkill -u darwin -f "darwin\.(judith|tripwire|hercules)" 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true
rm -f /etc/nginx/sites-enabled/darwin /etc/nginx/sites-available/darwin /etc/logrotate.d/darwin /usr/local/bin/darwin-report
if [ -f /etc/nginx/sites-available/default ] && [ ! -e /etc/nginx/sites-enabled/default ]; then
    ln -s /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default
fi
systemctl reload nginx 2>/dev/null || nginx -s reload 2>/dev/null || true
echo "Darwin services stopped and removed. nginx is back to its stock page."
if [ -d /etc/letsencrypt/live/darwin ]; then
    echo "The HTTPS certificate is kept. To delete it:  certbot delete --cert-name darwin"
fi
if [ "${1:-}" = "--purge" ]; then
    rm -rf /var/lib/darwin /srv/darwin-share /var/www/darwin-site /var/www/darwin-acme /opt/darwin /var/log/nginx/darwin-site.access.log*
    if [ -d /etc/letsencrypt/live/darwin ] && command -v certbot >/dev/null; then
        certbot delete --cert-name darwin --non-interactive >/dev/null 2>&1 && echo "HTTPS certificate deleted."
    fi
    userdel darwin 2>/dev/null || true
    echo "Data, code and the darwin user deleted."
else
    echo "Logs and keys are still in /var/lib/darwin (add --purge to delete them)."
fi
