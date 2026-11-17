# SOC-ML

Система обработки предупреждений безопасности на основе **Wazuh** и машинного обучения.

Веб-портал предназначен для просмотра предупреждений, анализа событий аутентификации и регистрации решений аналитика. Исходные предупреждения хранятся в Wazuh Indexer; решения сохраняются отдельно в `soc-ml-reviews-v1`.

## Состав

- `portal/` — веб-приложение на FastAPI и Jinja2, интерфейс аналитика.
- `portal/tools/` — создание пользователя Indexer и индекса решений.
- `ml/` — обработка Windows-событий, подготовка данных и обучение SGD-классификатора.

Портал обрабатывает предупреждения по указанным правилам Wazuh, в том числе SSH `5712`. Обучение и управление версиями SGD-классификатора реализованы в модуле `ml/`.

## Быстрый старт

Требуются Python 3.12, виртуальное окружение и доступ к Wazuh Indexer по HTTPS.

```bash
cd portal
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Создайте файл с паролем служебного пользователя Indexer, например `/etc/soc-ml-portal/indexer-password`, и установите для него права `0600`. Сертификат CA поместите в `/etc/soc-ml-portal/root-ca.pem`. Создайте локальный файл `portal/.env` на основе `.env.example` и укажите фактический адрес Indexer. Путь к каталогу с паролем задаётся переменной `CREDENTIALS_DIRECTORY`.

```bash
set -a
source .env
set +a
export CREDENTIALS_DIRECTORY=/etc/soc-ml-portal
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Портал доступен по адресу `http://127.0.0.1:8000/alerts`.

## Установка как службы

На сервере Wazuh под пользователем `root` выполните однократно:

```bash
python3 portal/tools/create_indexer_reader.py
python3 portal/tools/setup_indexer_reviews.py
```

Затем перенесите сертификат CA и пароль служебного пользователя на сервер портала. Файл `/etc/soc-ml-portal.env` создаётся по образцу `portal/.env.example`, но должен содержать собственный секрет `SOCML_PORTAL_SECRET` (например, результат `python3 -c 'import secrets; print(secrets.token_hex(32))'`). Установите права `0600` на пароль и файл переменных окружения.

На сервере портала:

```bash
cd portal
bash install.sh
systemctl status soc-ml-portal.service --no-pager
```

В службе используется порт `8000`. Разрешайте доступ только из доверенной сети: в текущем варианте портал не поддерживает вход пользователей и HTTPS в браузере. При работе с самостоятельно подписанным сертификатом Indexer требуется доверенный CA; в коде отключена только проверка совпадения имени узла с сертификатом.

