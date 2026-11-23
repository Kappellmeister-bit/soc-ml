#!/usr/bin/env bash
# Stage only. Never change systemd or live models here.
set -euo pipefail
umask 077
[[ "$(hostname -s)" == "soc-ml-01" ]] || { echo 'ОТКАЗ: запускать только на soc-ml-01' >&2; exit 2; }
[[ "${EUID}" -eq 0 ]] || { echo 'ОТКАЗ: нужен root' >&2; exit 2; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
for name in ssh_workflow_cycle.py ssh_feedback_worker.py ssh_feedback_export.py ssh_feedback_candidate_runner.py setup_ssh_workflow_access.py; do
  [[ -f "${root}/ml_scripts/${name}" ]] || { echo "Нет файла: ${name}" >&2; exit 2; }
done
[[ -x /opt/soc-ml/.venv/bin/python ]] || exit 2
[[ -d /opt/soc-ml/scripts ]] || exit 2
python3 "${root}/tools/check_compat.py" ml
/opt/soc-ml/.venv/bin/python -m py_compile "${root}"/ml_scripts/*.py
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup="/root/socml-workflow-ml-backup-${stamp}"
mkdir -p "${backup}/ml_scripts" "${backup}/systemd"
for name in ssh_workflow_cycle.py ssh_feedback_worker.py ssh_feedback_export.py ssh_feedback_candidate_runner.py setup_ssh_workflow_access.py; do
  if [[ -f "/opt/soc-ml/scripts/${name}" ]]; then
    cp -p "/opt/soc-ml/scripts/${name}" "${backup}/ml_scripts/${name}"
  fi
  install -m 0750 -o root -g root "${root}/ml_scripts/${name}" "/opt/soc-ml/scripts/${name}"
done
printf 'BACKUP=%s\n' "${backup}"
printf 'STAGED: scripts only. Indexer, models and systemd unchanged.\n'
