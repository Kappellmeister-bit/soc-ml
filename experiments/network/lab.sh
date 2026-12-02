#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID -eq 0 && $(hostname -s) == soc-lab-01 ]] || { echo 'Запустить от root на LAB'; exit 1; }
conf=/var/ossec/etc/ossec.conf
log=/var/log/socml-network-replay.jsonl
[[ ! -e $log ]] || { echo 'Журнал уже существует, повторный импорт запрещён'; exit 1; }
if grep -Fq "$log" "$conf"; then echo 'Настройка уже существует, остановлено'; exit 1; fi
backup="$conf.socml-network-$(date -u +%Y%m%dT%H%M%SZ).bak"
cp -a "$conf" "$backup"
install -o root -g root -m 644 /dev/null "$log"
python3 - "$conf" "$log" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text(); close='</ossec_config>'; i=s.rfind(close)
if i<0: raise SystemExit('Не найден конец ossec_config')
p.write_text(s[:i]+f'  <localfile>\n    <log_format>json</log_format>\n    <location>{sys.argv[2]}</location>\n  </localfile>\n'+s[i:])
PY
if ! /var/ossec/bin/wazuh-logcollector -t; then cp -a "$backup" "$conf"; rm -f "$log"; exit 1; fi
systemctl restart wazuh-agent
systemctl is-active wazuh-agent
echo 'Журнал настроен. События ещё не записаны.'
