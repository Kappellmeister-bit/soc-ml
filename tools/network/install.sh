#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
[[ $EUID -eq 0 && $# -eq 1 ]] || { echo 'Запуск: sudo bash tools/network/install.sh КАТАЛОГ_CSV'; exit 2; }
SRC=$(realpath "$1")
PY=/opt/soc-ml/.venv/bin/python
ML=/opt/soc-ml/scripts
DATA=/var/lib/soc-ml/network-data
[[ -x $PY && -f $ML/ssh_model.py && -f /etc/soc-ml/indexer.env ]]
# Проверка зафиксированных выборок перед изменениями.
"$PY" "$ROOT/ml/train_network.py" --data-dir "$SRC" --check
backup=$(mktemp -d /var/backups/socml-network-XXXXXX)
chmod 700 "$backup"
for timer in soc-ml-network.timer soc-ml-network-feedback.timer; do
  if systemctl cat "$timer" >/dev/null 2>&1; then systemctl stop "$timer"; fi
done
for svc in soc-ml-network.service soc-ml-network-feedback.service; do
  if systemctl cat "$svc" >/dev/null 2>&1; then systemctl stop "$svc"; fi
done
install -d -m 700 "$DATA"
for cat in port_scan dos; do
  if [[ -e $DATA/$cat.csv ]]; then cmp "$SRC/$cat.csv" "$DATA/$cat.csv"; else install -m 600 "$SRC/$cat.csv" "$DATA/$cat.csv"; fi
done
for name in network_workflow.py setup_network.py train_network.py; do
  if [[ -e $ML/$name ]]; then cp -a "$ML/$name" "$backup/"; fi
  install -m 644 "$ROOT/ml/$name" "$ML/$name"
done
"$PY" "$ML/setup_network.py"
for f in "$ROOT"/systemd/soc-ml-network*; do
  name=$(basename "$f")
  if [[ -e /etc/systemd/system/$name ]]; then cp -a "/etc/systemd/system/$name" "$backup/"; fi
  install -m 644 "$f" /etc/systemd/system/
done
systemctl daemon-reload
# Реестры и активные версии не перезаписываются.
"$PY" "$ML/network_workflow.py" status
printf 'Резервная копия: %s\n' "$backup"
echo 'Обучение, активация и запуск таймеров выполняются отдельными командами.'
