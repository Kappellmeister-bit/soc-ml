#!/usr/bin/env python3
"""Извлечение SSH-признаков; прогноз только при наличии версии модели.

Такой режим позволяет собирать признаки на чистой установке без обученной модели.
"""
from pathlib import Path
from types import SimpleNamespace

import ssh_features
import ssh_workflow_cycle


def main():
    client = ssh_features.get_client()
    try:
        params = SimpleNamespace(
            days=2, settle_seconds=180, alert_limit=1000,
            event_limit=2000, history_limit=30000,
            source_registry='/etc/soc-ml/ssh-source-registry.json', write=True,
        )
        ssh_features.execute(client, params)
        store = Path(ssh_workflow_cycle.DEFAULT_STORE)
        proto = Path('/var/lib/soc-ml/ssh-prototype-v3')
        has_prototype = all((proto / f'prototype-v3-0002.{ext}').is_file()
                            for ext in ('json', 'joblib'))
        if ssh_workflow_cycle.current_version(store) or has_prototype:
            args = ssh_workflow_cycle.parse_args(['--write', '--skip-features'])
            ssh_workflow_cycle.cycle(client, args)
        else:
            print('Признаки обновлены; обученная модель отсутствует, прогноз пропущен')
    finally:
        client.close()


if __name__ == '__main__':
    main()
