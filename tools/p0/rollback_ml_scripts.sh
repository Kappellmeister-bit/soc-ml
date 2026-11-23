#!/usr/bin/env bash
# Restore files from stage_ml.sh snapshot; remove only new workflow script files.
set -euo pipefail
[[ "$(hostname -s)" == "soc-ml-01" && "${EUID}" -eq 0 ]] || exit 2
backup="${1:?Usage: bash rollback_ml_scripts.sh /root/socml-workflow-ml-backup-TIMESTAMP}"
[[ -d "${backup}/ml_scripts" ]] || exit 2
for name in ssh_workflow_cycle.py ssh_feedback_worker.py ssh_feedback_export.py ssh_feedback_candidate_runner.py setup_ssh_workflow_access.py; do
  saved="${backup}/ml_scripts/${name}"
  if [[ -f "${saved}" ]]; then
    install -m 0750 -o root -g root "${saved}" "/opt/soc-ml/scripts/${name}"
  else
    rm -f "/opt/soc-ml/scripts/${name}"
  fi
done
printf 'ML scripts restored; do not delete Indexer indices or trained versions.\n'
