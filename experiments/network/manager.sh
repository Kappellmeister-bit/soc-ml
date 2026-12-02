#!/bin/bash
set -euo pipefail
[[ $# -eq 1 ]] || { echo "Укажите файл events.jsonl"; exit 2; }
events=$(realpath "$1")
cd "$(dirname "$0")"
target=/var/ossec/etc/rules/socml_network_replay_rules.xml
[[ $EUID -eq 0 && $(hostname -s) == soc-ml-01 ]] || { echo 'Запустить от root на ML'; exit 1; }
if [[ -e $target ]]; then echo "Файл $target уже существует. Остановлено."; exit 1; fi
if grep -R -E 'id="(100510|100511)"' /var/ossec/etc/rules /var/ossec/ruleset/rules; then echo 'Конфликт ID правил'; exit 1; fi
install -o root -g wazuh -m 640 socml_network_replay_rules.xml "$target"
if ! /var/ossec/bin/wazuh-analysisd -t; then rm -f "$target"; exit 1; fi
for spec in port_scan:100510 dos:100511; do
  catname=${spec%:*}; rule=${spec#*:}
  sample=$(python3 -c 'import json,sys; print(next(l.strip() for l in open(sys.argv[2]) if json.loads(l)["socml"]["category"]==sys.argv[1]))' "$catname" "$events")
  if ! printf '%s\n' "$sample" | /var/ossec/bin/wazuh-logtest -U "$rule:7:json"; then rm -f "$target"; echo 'Правило не прошло logtest'; exit 1; fi
done
systemctl restart wazuh-manager
systemctl is-active wazuh-manager
