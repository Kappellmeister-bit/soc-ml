#!/usr/bin/env bash
# Restore earlier units from enable_ml.sh snapshot. Models and data unchanged.
set -euo pipefail
[[ "$(hostname -s)" == "soc-ml-01" && "${EUID}" -eq 0 ]] || exit 2
backup="${1:?Usage: bash rollback_ml_units.sh /root/socml-workflow-units-backup-TIMESTAMP}"
[[ -d "${backup}/systemd" ]] || exit 2
systemctl disable --now soc-ml-feedback.timer || true
for path in /etc/systemd/system/soc-ml-shadow.service.d/10-workflow.conf \
            /etc/systemd/system/soc-ml-feedback.service \
            /etc/systemd/system/soc-ml-feedback.timer; do
  saved="${backup}/systemd/$(basename "${path}")"
  if [[ -f "${saved}" ]]; then
    install -m 0644 "${saved}" "${path}"
  else
    rm -f "${path}"
  fi
done
systemctl daemon-reload
systemctl enable --now soc-ml-shadow.timer
printf 'Systemd units restored. Any previous feedback timer must be enabled manually if needed.\n'
