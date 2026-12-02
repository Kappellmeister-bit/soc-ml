#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || exit 2
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
APP=/opt/soc-ml-portal/app
ENV=/etc/soc-ml-portal.env
[[ -f $APP/wazuh_repository.py && -f $ENV ]]
backup=$(mktemp -d /var/backups/socml-network-ui-XXXXXX)
chmod 700 "$backup"
cp -a "$APP" "$ENV" "$backup/"
systemctl stop soc-ml-portal
install -m 644 "$ROOT/portal/app/main.py" "$ROOT/portal/app/wazuh_repository.py" "$APP/"
for name in alerts.html analytics.html detail.html; do install -m 644 "$ROOT/portal/app/templates/$name" "$APP/templates/"; done
sed -i '/^SOCML_WAZUH_RULES=/d' "$ENV"
printf '\nSOCML_WAZUH_RULES=5712,5763,100510,100511\n' >> "$ENV"
systemctl start soc-ml-portal
echo "Резервная копия: $backup"
