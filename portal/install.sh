#!/usr/bin/env bash
set -euo pipefail

[[ "$(id -u)" == 0 ]] || { echo "Требуются права root" >&2; exit 1; }
BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! id socportal >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/soc-ml-portal --shell /usr/sbin/nologin socportal
fi

install -d -m 0755 /opt/soc-ml-portal
install -d -m 0755 /etc/soc-ml-portal
cp -r "$BASE/app" /opt/soc-ml-portal/
cp "$BASE/requirements.txt" /opt/soc-ml-portal/
chown -R root:root /opt/soc-ml-portal/app /opt/soc-ml-portal/requirements.txt

if [[ ! -x /opt/soc-ml-portal/.venv/bin/python ]]; then
  python3 -m venv /opt/soc-ml-portal/.venv
fi
/opt/soc-ml-portal/.venv/bin/pip install -r /opt/soc-ml-portal/requirements.txt

install -m 0644 "$BASE/systemd/soc-ml-portal.service" /etc/systemd/system/soc-ml-portal.service
systemctl daemon-reload

if [[ -s /etc/soc-ml-portal/indexer-password && -s /etc/soc-ml-portal/root-ca.pem && -s /etc/soc-ml-portal.env ]]; then
  systemctl enable soc-ml-portal.service
  systemctl restart soc-ml-portal.service
else
  echo "Нет конфигурации Indexer. Служба не запущена."
fi
