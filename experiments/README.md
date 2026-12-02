# Демонстрация SSH Brute Force

Для сетевых категорий см. [демонстрацию Port Scan и DoS](../docs/NETWORK.md).

Генератор формирует связанные синтетические события и предупреждения Wazuh. Причины выбора данных, сценарии и ограничения описаны в [SYNTHETIC_DATA.md](../docs/SYNTHETIC_DATA.md).

## 1. Быстрая проверка без Wazuh

Из корня репозитория в Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r ml/requirements.txt
PYTHON=.venv/bin/python bash experiments/demo.sh
```

Сценарий создаёт `data/demo/`, генерирует данные, обучает первую модель, активирует её, создаёт инкрементального кандидата и показывает статус версий. При одобрении кандидата проверяет его активацию и откат. Если кандидат не проходит контроль качества, активная модель остаётся прежней. Если не одобрена первая версия, сценарий остановится на попытке активации. Числа могут отличаться в разных версиях библиотек. Повторный запуск требует нового выходного каталога, например `bash experiments/demo.sh data/demo-2` (с тем же `PYTHON`).

Демонстрация не подключается к Indexer и не изменяет установленную систему. `sample_data/` содержит 24 примера формата, недостаточных для обучения. Для полноценной демонстрации скрипт генерирует 2 000 размеченных наблюдений. Метки, исходные документы, признаки и контрольные суммы сохраняются локально. При необходимости `evaluate_ssh.py` выполняет отдельную проверку качества на CSV; это не требуется для запуска системы.

## 2. Сквозная проверка с Wazuh

Только на выделенном лабораторном стенде с установленными сервером и порталом (см. [установку](../README.md#установка)). Предварительно сделайте независимую резервную копию выключенной ВМ. Действия ниже предполагают свежий основной реестр без версий, Wazuh Indexer на ML-сервере, существующий индекс предупреждений и доступ администратора Indexer для импорта/верификации. На портале отключите Auto FP, разрешите оба правила 5712/5763 и не ограничивайте агентом (пустой `SOCML_WAZUH_AGENT` в конфигурации службы). Перезапустите портал после изменения конфигурации.

На ML-сервере, из корня репозитория, под root:

```bash
PY=/opt/soc-ml/.venv/bin/python
ML=/opt/soc-ml/scripts
DATA=/var/lib/soc-ml/datasets/ssh-demo
systemctl stop soc-ml-shadow.timer soc-ml-feedback.timer
systemctl stop soc-ml-shadow.service soc-ml-feedback.service
"$PY" experiments/generate_ssh_data.py --out "$DATA" --seed 42
"$PY" "$ML/ssh_model.py" train --allow-synthetic \
  --train-file "$DATA/train_initial.csv" --validation-file "$DATA/validation.csv"
"$PY" "$ML/ssh_model.py" promote --version v0001
curl -ksS -u admin 'https://127.0.0.1:9200/_cat/indices/wazuh-alerts-*?h=index&s=index:desc'
```

Выберите существующий индекс из вывода (не создавайте новый индекс), затем укажите его по запросу:

```bash
read -r -p 'Имя существующего индекса Wazuh: ' INDEX
"$PY" experiments/import_ssh_data.py --data "$DATA" \
  --out /var/lib/soc-ml/datasets/demo-import-u1 --index "$INDEX" \
  --run demo-u1 --per-class 5 --write
systemctl start soc-ml-shadow.service
journalctl -u soc-ml-shadow.service -n 25 --no-pager
```

Импорт добавляет документы с уникальными идентификаторами и префиксом `[SYNTHETIC SOC-ML ...]`, не перезаписывает существующие предупреждения. Запуск без `--write` создаёт только локальный предварительный манифест (для записи используйте новый `--out`). При неполном импорте остановитесь, проверьте `bulk-results.jsonl` и восстановите резервную копию при необходимости. Не запускайте повторно импорт для уже использованных групп источников. Доступны `--split update_1|update_2|update_3` и `--age-seconds` (по умолчанию 600 секунд; для проверки свежих предупреждений после включения Auto FP — 0). При свежем импорте штатная служба ожидает 180 секунд с момента события.

Откройте `/alerts` в портале. Синтетические предупреждения агента `synthetic-ssh-lab` должны иметь ML-оценки. Разметьте десять целевых предупреждений по эталонному манифесту (не по прогнозу):

```bash
python3 - <<'PY'
import json
from pathlib import Path
for row in json.loads(Path('/var/lib/soc-ml/datasets/demo-import-u1/manifest.json').read_text()):
    print('TP' if row['label'] == 1 else 'FP', row['wazuh_doc_id'])
PY
```

Подтвердите ручные решения по исходному манифесту и запустите службу дообучения:

```bash
"$PY" "$ML/verify_synthetic_feedback.py" \
  --manifest /var/lib/soc-ml/datasets/demo-import-u1/manifest.json \
  --original "$DATA/manifest.jsonl" --ca /etc/soc-ml/root-ca.pem
"$PY" "$ML/verify_synthetic_feedback.py" \
  --manifest /var/lib/soc-ml/datasets/demo-import-u1/manifest.json \
  --original "$DATA/manifest.jsonl" --ca /etc/soc-ml/root-ca.pem --write
"$PY" "$ML/ssh_feedback_worker.py"
systemctl start soc-ml-feedback.service
"$PY" "$ML/ssh_model.py" status
```

Кандидат создаётся автоматически, но не активируется. При PASS оператор может активировать его и откатить модель; при FAIL предыдущая модель остаётся активной. Повторная обработка той же порции меток не создаёт дубликат отклонённого кандидата; новые метки позволяют продолжить работу. Автоматические FP-решения не являются подтверждёнными метками. Для проверки Auto FP включите только SSH в `/settings/auto-fp`, импортируйте ранее не использованные группы из `update_2` с уникальным `--run` и `--age-seconds 0`; после штатного интервала обработки проверьте новые решения с `origin=auto_ml`. Старые предупреждения и решения аналитика не должны изменяться. Срабатывание зависит от оценки модели и наличия подходящих новых предупреждений.

После проверки выключите Auto FP, если он не требуется, и восстановите штатный запуск таймеров:

```bash
systemctl start soc-ml-shadow.timer soc-ml-feedback.timer
```

Манифесты, датасеты, обученные модели и результаты конкретных испытаний не публикуются в Git, за исключением небольшого `sample_data/`.
