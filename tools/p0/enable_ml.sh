#!/usr/bin/env bash
# Activate workflow only after one-time Indexer privileges and successful preview.
set -euo pipefail
umask 077
[[ "$(hostname -s)" == "soc-ml-01" && "${EUID}" -eq 0 ]] || { echo 'Нужен root на soc-ml-01' >&2; exit 2; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
for x in ssh_workflow_cycle.py ssh_feedback_worker.py ssh_feedback_candidate_runner.py ssh_feedback_export.py; do
  [[ -f "/opt/soc-ml/scripts/${x}" ]] || { echo "Сначала запустите stage_ml.sh: ${x}" >&2; exit 2; }
done
# Check that new index and current worker credentials really allow writes before changing timer.
/opt/soc-ml/.venv/bin/python /opt/soc-ml/scripts/ssh_workflow_cycle.py --skip-features --write
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup="/root/socml-workflow-units-backup-${stamp}"
mkdir -p "${backup}/systemd"
for path in /etc/systemd/system/soc-ml-shadow.service.d/10-workflow.conf \
            /etc/systemd/system/soc-ml-feedback.service \
            /etc/systemd/system/soc-ml-feedback.timer; do
  if [[ -f "${path}" ]]; then
    cp -p "${path}" "${backup}/systemd/$(basename "${path}")"
  fi
done
mkdir -p /etc/systemd/system/soc-ml-shadow.service.d
install -m 0644 "${root}/systemd/soc-ml-shadow.service.d-10-workflow.conf" \
  /etc/systemd/system/soc-ml-shadow.service.d/10-workflow.conf
install -m 0644 "${root}/systemd/soc-ml-feedback.service" \
  /etc/systemd/system/soc-ml-feedback.service
install -m 0644 "${root}/systemd/soc-ml-feedback.timer" \
  /etc/systemd/system/soc-ml-feedback.timer
systemctl daemon-reload
systemctl start soc-ml-shadow.service
systemctl start soc-ml-feedback.service
systemctl enable --now soc-ml-feedback.timer
systemctl enable --now soc-ml-shadow.timer
systemctl is-active --quiet soc-ml-shadow.timer
systemctl is-active --quiet soc-ml-feedback.timer
printf 'BACKUP=%s\n' "${backup}"
printf 'ENABLED: shadow and feedback timers. Candidates are NOT auto-activated.\n'
