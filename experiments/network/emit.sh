#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 && $(hostname -s) == soc-lab-01 && $# -eq 1 ]] || { echo 'Запуск на LAB: sudo bash emit.sh events.jsonl'; exit 2; }
log=/var/log/socml-network-replay.jsonl
[[ -f $log ]]
systemctl is-active --quiet wazuh-agent
python3 - "$1" "$log" <<'PY'
import fcntl, json, pathlib, sys
rows = [json.loads(x) for x in pathlib.Path(sys.argv[1]).read_text().splitlines() if x.strip()]
assert rows and all(set(r)=={'socml'} and r['socml']['origin']=='cicids_replay' and r['socml']['schema']=='flow-window-v1' and 'label' not in r['socml'] for r in rows), 'Некорректные события'
batches = {r['socml']['batch_id'] for r in rows}
assert len(batches)==1, 'Нужна одна порция'
with open(sys.argv[2], 'a+', encoding='utf-8') as f:
    fcntl.flock(f, fcntl.LOCK_EX)
    f.seek(0)
    existing = [json.loads(x)['socml'] for x in f if x.strip()]
    if any(r['batch_id'] in batches for r in existing):
        raise SystemExit('Порция уже отправлена')
    for r in rows:
        f.write(json.dumps(r, ensure_ascii=False)+'\n')
print('Отправлено окон:', len(rows))
PY
