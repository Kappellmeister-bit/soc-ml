#!/usr/bin/env bash
set -euo pipefail
[[ "$(hostname -s)" == "soc-ui-01" && "${EUID}" -eq 0 ]] || exit 2
backup="${1:?Usage: bash rollback_ui.sh /root/socml-workflow-ui-backup-TIMESTAMP}"
[[ -f "${backup}/wazuh_repository.py" && -f "${backup}/detail.html" ]] || exit 2
install -m 0644 -o root -g root "${backup}/wazuh_repository.py" /opt/soc-ml-portal/app/wazuh_repository.py
install -m 0644 -o root -g root "${backup}/detail.html" /opt/soc-ml-portal/app/templates/detail.html
systemctl restart soc-ml-portal.service
systemctl is-active --quiet soc-ml-portal.service
printf 'UI restored.\n'
