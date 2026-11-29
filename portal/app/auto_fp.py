"""Local policy for automatic FP recommendations; nothing is enabled by default.

Only the portal operator can change policy. Auto decisions are NOT verified labels.
The web worker handles only approved SSH v3 predictions for now.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

POLICY_PATH = Path(os.environ.get('SOCML_AUTO_FP_POLICY',
                                  '/var/lib/soc-ml-portal/auto-fp-policy.json'))
EVENTS = {
    'ssh_bruteforce_alert': 'SSH Brute Force',
    'port_scan_alert': 'Port Scan',
    'dos_alert': 'DoS',
}
SUPPORTED = frozenset({'ssh_bruteforce_alert'})
DEFAULT_THRESHOLD = 0.20


class PolicyError(ValueError):
    pass


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds')


def _datetime(value):
    try:
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        if dt.tzinfo is None:
            raise ValueError('naive')
        return dt.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError) as exc:
        raise PolicyError('Некорректное время активации порога') from exc


def default_policy():
    return {
        'schema_version': 1,
        'revision': 'initial-disabled',
        'types': {key: {'enabled': False, 'threshold': DEFAULT_THRESHOLD,
                        'enabled_since': None} for key in EVENTS},
    }


def validate(policy):
    if not isinstance(policy, dict) or policy.get('schema_version') != 1:
        raise PolicyError('Несовместимая версия настроек')
    if set(policy.get('types') or {}) != set(EVENTS):
        raise PolicyError('Недопустимый набор сценариев')
    for name, value in policy['types'].items():
        if not isinstance(value, dict) or set(value) != {'enabled', 'threshold', 'enabled_since'}:
            raise PolicyError(f'Повреждены настройки {name}')
        threshold = value['threshold']
        if (isinstance(threshold, bool) or not isinstance(threshold, (int, float))
                or not math.isfinite(threshold) or not 0 <= threshold <= 1):
            raise PolicyError(f'Недопустимый порог {name}')
        if not isinstance(value['enabled'], bool):
            raise PolicyError(f'Недопустимый флаг {name}')
        if value['enabled']:
            if name not in SUPPORTED:
                raise PolicyError(f'{name}: источник прогнозов ещё не подключён')
            _datetime(value['enabled_since'])
        elif value['enabled_since'] is not None:
            raise PolicyError(f'{name}: время активации должно быть пустым')
    return policy


def load(path=None):
    path = Path(path if path is not None else POLICY_PATH)
    if not path.exists():
        return default_policy()
    try:
        with path.open(encoding='utf-8') as stream:
            policy = json.load(stream)
    except (OSError, ValueError) as exc:
        raise PolicyError('Не удаётся прочитать настройки: классификация отключена') from exc
    return validate(policy)


def update(current, changes, *, now=None):
    """Atomic logical edit; rearm on threshold changes to avoid retroactive labels."""
    validate(current)
    moment = now or utc_now()
    _datetime(moment)
    next_policy = copy.deepcopy(current)
    if set(changes) != set(EVENTS):
        raise PolicyError('Ожидались настройки всех сценариев')
    for key in EVENTS:
        change = changes[key]
        if not isinstance(change, dict) or set(change) != {'enabled', 'threshold'}:
            raise PolicyError(f'Нет полного набора полей для {key}')
        value = change['threshold']
        if isinstance(value, str):
            try:
                value = float(value.strip())
            except ValueError as exc:
                raise PolicyError(f'Некорректное значение порога {key}') from exc
        enabled = change['enabled']
        if not isinstance(enabled, bool):
            raise PolicyError('Недопустимое значение переключателя')
        prior = current['types'][key]
        new = next_policy['types'][key]
        new['enabled'] = enabled
        new['threshold'] = value
        if enabled and (not prior['enabled'] or prior['threshold'] != value):
            new['enabled_since'] = moment
        elif not enabled:
            new['enabled_since'] = None
    next_policy['revision'] = hashlib.sha256((moment + json.dumps(
        next_policy['types'], sort_keys=True, ensure_ascii=False)).encode()).hexdigest()[:16]
    return validate(next_policy)


def save(policy, path=None):
    validate(policy)
    path = Path(path if path is not None else POLICY_PATH)
    if not path.parent.is_dir():
        raise PolicyError('Каталог настроек отсутствует')
    fd, temp = tempfile.mkstemp(prefix='.auto-fp-', dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(policy, stream, indent=2, ensure_ascii=False)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def verify_admin_token(supplied):
    cred_dir = os.environ.get('CREDENTIALS_DIRECTORY', '')
    if not cred_dir:
        return False
    try:
        token = (Path(cred_dir) / 'auto_fp_admin_token').read_text(encoding='utf-8').strip()
    except OSError:
        return False
    return bool(token and supplied and hmac.compare_digest(token, supplied))


def is_new_prediction(prediction_time, enabled_since):
    return _datetime(prediction_time) >= _datetime(enabled_since)
