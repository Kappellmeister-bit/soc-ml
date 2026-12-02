# Port Scan и DoS

Сетевые категории обрабатывают размеченные окна CICIDS2017 Improved, воспроизводимые через JSON-журнал агента Wazuh. Это лабораторная демонстрация классификации предупреждений, а не датчик живого трафика. Правила 100510/100511 распознают категорию и происхождение replay-события; проверка порога формирования окна производится в Python. Исходные Wazuh-документы не модифицируются.

## Данные

Источник: [CICIDS2017 Improved](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html). Исходный архив и большие CSV не входят в Git. Используйте сохранённые `port_scan.csv` и `dos.csv` либо подготовьте их из исходного архива:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r experiments/network/requirements.txt
.venv/bin/python experiments/network/prepare_network_data.py \
  --archive /path/to/CICIDS2017_improved.zip --out data/network
```

Для воспроизведения зафиксированных выборок требуется точное совпадение CSV; контрольные суммы проверяет `train_network.py`. При несовпадении используйте сохранённые CSV, не отключайте проверку. Порядок сериализации чисел может зависеть от версий pandas/NumPy. Признаки агрегируются по паре Src/Dst IP в непересекающихся 5-секундных окнах по времени завершения потоков. Port Scan: не менее 5 различных портов назначения; DoS: не менее 2 потоков или 84 пакетов. Смешанные окна и другие атаки исключаются. Метка, IP и время не передаются модели. Разделение хронологическое; окна одной кампании не являются независимыми атаками.

| Признак | Смысл |
|---|---|
| `n`, `ports` | Число потоков, уникальных портов назначения |
| `packets`, `bytes` | Суммарное число пакетов и байтов |
| `fwd`, `bwd` | Число пакетов по направлениям |
| `syn`, `rst`, `ack` | Суммарные счётчики TCP-флагов |
| `no_reply`, `short`, `tcp` | Доли потоков без ответных пакетов, короче 100 мс, TCP |
| `duration` | Средняя длительность потока, мкс |

Схема `flow-window-v1`. Отдельные модели и runtime для Port Scan и DoS; общие прогнозы и метки. Идентификаторы прогнозов включают категорию, версию модели и ключ вектора.

## Развёртывание с чистого стенда

Требуется установленный Wazuh Manager/Indexer, зарегистрированный агент `soc-lab-01`, изолированная сеть и доверенный CA. HTTP-интерфейс Indexer должен быть доступен порталу с ограничением доступа по сети. Для установки SSH используйте основной [README](../README.md). При чистом развёртывании базовый установщик запускается с временной учётной записью admin для создания индексов. Сразу остановите таймеры и службы, затем создайте служебные учётные записи (однократно, только на чистом Indexer):

```bash
systemctl stop soc-ml-shadow.timer soc-ml-feedback.timer
systemctl stop soc-ml-shadow.service soc-ml-feedback.service
/opt/soc-ml/.venv/bin/python tools/setup_socml_accounts.py
```

Скрипт на локальном Indexer создаёт worker и portal-reader, проверяет чтение и переключает сервер на worker. Пароль портала сохраняется вне репозитория в `/root/socml-portal-reader-password`. Передайте только CA и пароль через защищённый канал на UI; установка портала запрашивает адрес и реквизиты. Не запускайте скрипт повторно на существующих учётных записях. SSH-модель устанавливается по основной инструкции или по [демонстрации SSH](../experiments/README.md).

На ML из корня репозитория, от root, с двумя проверенными CSV в `/root/network-data`:

```bash
bash tools/network/install.sh /root/network-data
PY=/opt/soc-ml/.venv/bin/python
ML=/opt/soc-ml/scripts
"$PY" "$ML/train_network.py" --data-dir /var/lib/soc-ml/network-data
"$PY" "$ML/network_workflow.py" status
```

Установщик проверяет хеши, сохраняет данные в защищённом каталоге, создаёт индекс, mapping и роль, устанавливает отдельные systemd units. Не изменяет реестры моделей. Команду обучения выполняют только при отсутствии существующего реестра. После PASS каждой первичной модели:

```bash
"$PY" "$ML/network_workflow.py" promote --category port_scan --version v0001
"$PY" "$ML/network_workflow.py" promote --category dos --version v0001
```

На UI выполните базовую установку `bash tools/install.sh portal`; по умолчанию в очереди все четыре правила. При обновлении существующего портала можно использовать `bash tools/network/enable-portal.sh` (сохраняет реквизиты и резервирует файлы). На уже настроенном стенде не повторяйте создание пользователей, обучение, установку правил или импорт ранее использованных порций.

## Контрольная порция

На ML подготовьте данные, не записывая ничего в Indexer:

```bash
python3 experiments/network/make_replay.py \
  --data-dir /var/lib/soc-ml/network-data --out /root/replay-test \
  --batch demo-network-test --split test --per-class 5
bash experiments/network/manager.sh /root/replay-test/events.jsonl
```

Правила устанавливаются однократно; скрипт проверяет конфликты и выполняет logtest. На LAB разместите каталог репозитория и передайте только `events.jsonl` (эталон `truth.jsonl` оставьте отдельно). От root на LAB:

```bash
bash experiments/network/lab.sh
sleep 10
bash experiments/network/emit.sh /root/replay-test/events.jsonl
```

После индексации на ML:

```bash
systemctl start soc-ml-network.service
journalctl -u soc-ml-network.service -n 25 --no-pager
```

Ожидаются 20 прогнозов для свежего стенда. Портал показывает очередь, оценки, карточки и ручные решения всех категорий. При повторном цикле новые прогнозы для той же версии не создаются. `test` не используется для обучения.

## Подтверждение и обновление

Подготовьте другую порцию через `make_replay.py` с `--split update_1 --batch demo-network-update --out /root/replay-update` (при `--per-class 5` — 18 окон, поскольку в Port Scan только 3 отрицательных объекта update_1). На LAB повторите только `emit.sh` для нового файла. После классификации разметьте порцию по отдельному `truth.jsonl`, сопоставляя `window_id` в карточке. На ML:

```bash
PY=/opt/soc-ml/.venv/bin/python
ML=/opt/soc-ml/scripts
"$PY" "$ML/network_workflow.py" confirm --batch demo-network-update
"$PY" "$ML/network_workflow.py" confirm --batch demo-network-update --write
systemctl start soc-ml-network-feedback.service
"$PY" "$ML/network_workflow.py" status
```

Подтверждение требует admin и совпадения ручного решения с неизменённым CSV. Feedback использует worker. Только update-окна с актуальными подтверждёнными метками допускаются к обновлению; группы, уже использованные при обучении, и test/validation исключаются. SGD обновляет копию активной модели на новой порции. Фиксируются scaler, веса и порог; на общей validation должны выполняться Recall=1, отсев FP≥20%, отсутствие роста FN и FP. PASS не заменяет активную версию автоматически.

```bash
# Только для одобренного кандидата соответствующей категории.
"$PY" "$ML/network_workflow.py" promote --category port_scan --version v0002
"$PY" "$ML/network_workflow.py" promote --category dos --version v0002
systemctl start soc-ml-network.service
# Откат при необходимости к ранее активированной версии:
# "$PY" "$ML/network_workflow.py" rollback --category port_scan --version v0001
```

Прогнозы для новой версии создаются отдельно. Повторный запуск не должен создавать новые векторы/прогнозы для той же версии или повторно использовать метки. Периодическое выполнение после проверки:

```bash
systemctl enable --now soc-ml-shadow.timer soc-ml-feedback.timer \
  soc-ml-network.timer soc-ml-network-feedback.timer
systemctl list-timers --all | grep soc-ml
```

Две службы прогнозирования используют интервал 2 минуты после завершения; две службы Feedback — 30 минут. Интервалы не являются измерением задержек. Сетевой Auto FP не поддерживается, активные модели используются для рекомендаций. Подтверждение реальных сетевых инцидентов и полный replay после исправления использованной метки не реализованы. При остановке сетевой обработки отключите соответствующие таймеры, не удаляя данные и модели.
