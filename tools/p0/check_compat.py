#!/usr/bin/env python3
"""Reject deployment if critical VM code differs from collected Nov 23 snapshots.

This script is intentionally strict. Refresh source snapshot and rebase the patch
instead of force-applying it to an unknown current version.
"""
import argparse
import hashlib
from pathlib import Path

EXPECTED = {
    'ml': {
        '/opt/soc-ml/scripts/ssh_features.py': 'd1a9877e4c0f6d989555a679c9db4b58987b777fd705470a2b203fa60a52aac4',
        '/opt/soc-ml/scripts/ssh_inference.py': '17bb5a2eb990ba0897066ea0cca758be8a5a1ea814508ca1ccedce0867fcc188',
        '/opt/soc-ml/scripts/ssh_shadow_pipeline.py': '35e0955db786aea408c09e4ad9118069ee224a2231cf57fdec5806defac7e489',
        '/opt/soc-ml/scripts/ssh_model.py': 'd492ff14df360e6ccff7e010b581d7413ec96b1ebdc46c7c9cfe0f734e8d1550',
        '/opt/soc-ml/scripts/build_ssh_dataset.py': 'ffb8fce64244294d92696e6371c764365eea3044e4b2b3e09d2a970d2b04c34d',
        '/opt/soc-ml/scripts/ssh_prototype.py': 'c149cf3dcdf41f472f8ca2a0c685dca7753bb904dc0638bc54db3c8c65e268b8',
    },
    'ui': {
        '/opt/soc-ml-portal/app/wazuh_repository.py': '0bebd858661fe0b099986aaf057e4f0e1218eb61001a8015d542b60f57860f14',
        '/opt/soc-ml-portal/app/templates/detail.html': 'f501255c1c0496c9a7427c0be60d3aac6aecd002b492150d48ade67e8ea0936e',
    },
}


def verify(files):
    differences = []
    for name, expected in files.items():
        path = Path(name)
        if not path.is_file():
            differences.append(f'Отсутствует: {name}')
            continue
        current = hashlib.sha256(path.read_bytes()).hexdigest()
        if current != expected:
            differences.append(f'Контрольная сумма изменилась: {name}\n  expected={expected}\n  actual={current}')
    return differences


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('role', choices=('ml', 'ui'))
    args = p.parse_args()
    differences = verify(EXPECTED[args.role])
    if differences:
        p.exit(2, 'ОТКАЗ: базовые исходники изменились после снимка. Нужен новый архив.\n' + '\n'.join(differences) + '\n')
    print(f'Совместимость исходников {args.role}: OK')


if __name__ == '__main__':
    main()
