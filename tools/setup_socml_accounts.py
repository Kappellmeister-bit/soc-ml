#!/usr/bin/env python3
"""Однократная настройка служебных пользователей на чистом Indexer."""
import getpass
import os
import secrets
from pathlib import Path
from opensearchpy import OpenSearch, NotFoundError

BASE = '/_plugins/_security/api'
ENV = Path('/etc/soc-ml/indexer.env')
WORKER_PASSWORD = Path('/etc/soc-ml/indexer-password')
PORTAL_PASSWORD = Path('/root/socml-portal-reader-password')
SCROLL = ['indices:data/read/scroll', 'indices:data/read/scroll/clear']


def connect(user, password):
    return OpenSearch(hosts=[{'host': '127.0.0.1', 'port': 9200}],
                      http_auth=(user, password), use_ssl=True, verify_certs=True,
                      ca_certs='/etc/soc-ml/root-ca.pem', timeout=30)


def perms(patterns, actions):
    return {'index_patterns': patterns, 'allowed_actions': actions}


def write_secret(path, value):
    tmp = path.with_name(path.name + '.new')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(value)
    os.replace(tmp, path)


def main():
    if os.geteuid() != 0:
        raise SystemExit('Запустите от root')
    if PORTAL_PASSWORD.exists():
        raise SystemExit('Файл пароля портала уже существует. Повторный запуск запрещён.')
    env = ENV.read_text()
    if 'SOCML_INDEXER_USER=admin\n' not in env:
        raise SystemExit('Ожидалась временная конфигурация admin. Изменений нет.')
    admin = connect('admin', getpass.getpass('Пароль admin Indexer: '))
    specs = {
        'socml-worker': (SCROLL, [
            perms(['wazuh-alerts-*', 'soc-ml-labels-v1', 'soc-ml-reviews-v1'], ['read', *SCROLL]),
            perms(['soc-ml-features-v3'], ['read', 'index', *SCROLL]),
            perms(['soc-ml-predictions-v1', 'soc-ml-prototype-predictions-v1', 'soc-ml-runtime-v1'], ['read', 'index']),
        ]),
        'socml-portal-reader': ([], [
            perms(['wazuh-alerts-*', 'soc-ml-predictions-v1', 'soc-ml-prototype-predictions-v1', 'soc-ml-runtime-v1', 'soc-ml-labels-v1'], ['read']),
            perms(['soc-ml-reviews-v1'], ['read', 'index']),
        ]),
    }
    passwords = {user: secrets.token_urlsafe(36) for user in specs}
    try:
        for user in specs:
            for kind in ('internalusers', 'roles', 'rolesmapping'):
                try:
                    admin.transport.perform_request('GET', f'{BASE}/{kind}/{user}')
                except NotFoundError:
                    continue
                raise SystemExit(f'{kind}/{user} уже существует. Не перезаписываем.')
        # Сохраняем новые реквизиты до операций API на случай частичного сбоя.
        pending = Path('/root/socml-worker-password.pending')
        if pending.exists():
            raise SystemExit('Найдены реквизиты незавершённой настройки. Остановлено.')
        write_secret(pending, passwords['socml-worker'] + '\n')
        write_secret(PORTAL_PASSWORD, passwords['socml-portal-reader'] + '\n')
        for user, (cluster, indexes) in specs.items():
            for kind, body in (
                ('roles', {'cluster_permissions': cluster, 'index_permissions': indexes, 'tenant_permissions': []}),
                ('internalusers', {'password': passwords[user]}),
                ('rolesmapping', {'users': [user], 'backend_roles': [], 'hosts': []}),
            ):
                admin.transport.perform_request('PUT', f'{BASE}/{kind}/{user}', body=body)
            print(f'Созданы пользователь и роль: {user}')
        for user, (_, indexes) in specs.items():
            client = connect(user, passwords[user])
            try:
                for item in indexes:
                    for pattern in item['index_patterns']:
                        result = client.search(index=pattern, body={'size': 0, 'query': {'match_all': {}}}, allow_no_indices=True)
                        total = result['hits']['total']
                        print(f'{user}: {pattern}: {total}')
            finally:
                client.close()
        write_secret(WORKER_PASSWORD, passwords['socml-worker'] + '\n')
        write_secret(ENV, env.replace('SOCML_INDEXER_USER=admin\n', 'SOCML_INDEXER_USER=socml-worker\n'))
        pending.unlink()
        print('OK: рабочая конфигурация переключена на socml-worker')
        print(f'Пароль портала сохранён: {PORTAL_PASSWORD} (0600)')
    finally:
        admin.close()


if __name__ == '__main__':
    main()
