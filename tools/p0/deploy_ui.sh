#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ "$(hostname -s)" == "soc-ui-01" && "${EUID}" -eq 0 ]] || { echo 'Нужен root на soc-ui-01' >&2; exit 2; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
app=/opt/soc-ml-portal/app
[[ -f "${app}/wazuh_repository.py" && -f "${app}/templates/detail.html" ]] || exit 2
[[ -x /opt/soc-ml-portal/.venv/bin/python ]] || exit 2
python3 "${root}/tools/check_compat.py" ui
/opt/soc-ml-portal/.venv/bin/python -m py_compile "${root}/portal_app/wazuh_repository.py"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup="/root/socml-workflow-ui-backup-${stamp}"
mkdir -p "${backup}"
cp -p "${app}/wazuh_repository.py" "${backup}/wazuh_repository.py"
cp -p "${app}/templates/detail.html" "${backup}/detail.html"
install -m 0644 -o root -g root "${root}/portal_app/wazuh_repository.py" "${app}/wazuh_repository.py"
install -m 0644 -o root -g root "${root}/portal_app/detail.html" "${app}/templates/detail.html"
/opt/soc-ml-portal/.venv/bin/python -m py_compile "${app}/wazuh_repository.py"
systemctl restart soc-ml-portal.service
systemctl is-active --quiet soc-ml-portal.service
printf 'BACKUP=%s\n' "${backup}"
printf 'DEPLOYED UI. Check /healthz and /alerts in browser.\n'
