#!/usr/bin/env python3
"""Создание служебной учётной записи Wazuh Indexer для портала."""
import base64
import getpass
import json
import os
import secrets
import ssl
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

CA = '/etc/wazuh-indexer/certs/root-ca.pem'
URL = 'https://127.0.0.1:9200/_plugins/_security/api/'
USER = 'socml-portal-reader'
ROLE = 'socml-portal-reader'
OUTPUT = Path('/root/socml-portal-reader-password')


def main():
    if os.geteuid() != 0:
        raise SystemExit('Требуются права root на сервере Wazuh')
    if OUTPUT.exists():
        raise SystemExit(f'{OUTPUT} уже существует; существующие учётные данные не изменены')
    admin = input('Имя администратора Indexer [admin]: ').strip() or 'admin'
    password = getpass.getpass('Пароль администратора Indexer: ')
    credential = base64.b64encode((admin + ':' + password).encode('utf-8')).decode('ascii')
    context = ssl.create_default_context(cafile=CA)
    context.check_hostname = False  # У сертификата может отсутствовать адрес localhost в SAN

    def put(suffix, body):
        req = Request(
            URL + suffix,
            data=json.dumps(body).encode('utf-8'),
            headers={'Content-Type': 'application/json', 'Authorization': 'Basic ' + credential},
            method='PUT',
        )
        try:
            with urlopen(req, context=context, timeout=12) as response:
                payload = response.read().decode('utf-8')
                print(f'{suffix}: HTTP {response.status} {payload[:200]}')
        except HTTPError as e:
            raise RuntimeError(f'{suffix}: HTTP {e.code} - проверьте права администратора API') from e

    new_password = secrets.token_urlsafe(36)
    put(f'roles/{ROLE}', {
        'description': 'SOC-ML portal - read-only Wazuh alerts',
        'cluster_permissions': [],
        'index_permissions': [{'index_patterns': ['wazuh-alerts-*'], 'allowed_actions': ['read']}],
        'tenant_permissions': [],
    })
    put(f'internalusers/{USER}', {
        'password': new_password,
        'description': 'Read-only service account for SOC-ML portal',
    })
    put(f'rolesmapping/{ROLE}', {
        'users': [USER],
        'backend_roles': [],
        'hosts': [],
    })
    fd = os.open(str(OUTPUT), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(new_password + '\n')
    print(f'Пароль сохранён в {OUTPUT} (доступен только root).')


if __name__ == '__main__':
    main()
