#!/usr/bin/env python3
# Периодическое дообучение
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path

import build_ssh_dataset as dataset
import ssh_features
import ssh_feedback_candidate_runner as runner
import ssh_feedback_export as exporter
import ssh_model

DEFAULT_OUTPUT = Path('/var/lib/soc-ml/datasets-v3')


@contextmanager
def cycle_lock(store: Path, execute: bool):
    if not execute:
        yield
        return
    if not store.is_dir():
        raise RuntimeError('Реестр моделей отсутствует')
    fd = os.open(store / '.ssh-feedback-worker.lock',
                 os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError('Предыдущий цикл feedback ещё работает') from exc
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def pending_candidate(store: Path, active: str):
    versions = runner.candidate_records(store)
    return [m['version'] for m in versions
            if m.get('kind') == 'incremental' and m.get('previous_version') == active
            and m.get('approved') is not False]


def process(client, store: Path, output_dir: Path, *, execute=False, max_records=100000):
    if max_records < 1:
        raise ValueError('max_records должен быть положительным')
    active = exporter.active_metadata(store)
    if active is None:
        return {'status': 'no_active_model', 'message': 'Нет активной одобренной модели; обучение пропущено'}
    # Один кандидат за цикл
    pending = pending_candidate(store, active['version'])
    if pending:
        return {'status': 'pending_candidate', 'active': active['version'],
                'candidates': pending, 'message': 'Требуется ручное решение по кандидату'}

    features = dataset.read_index(client, dataset.FEATURE_INDEX, max_records)
    labels = dataset.read_index(client, dataset.LABEL_INDEX, max_records)
    reviews = dataset.read_index(client, exporter.REVIEW_INDEX, max_records)
    rows, provenance, counts = exporter.select_rows(features, labels, reviews, active)
    summary = {
        'active': active['version'], 'features': len(features),
        'labels': len(labels), 'reviews': len(reviews),
        'eligible': len(rows), 'counts': {k: v for k, v in sorted(counts.items()) if v},
    }
    if not rows:
        return {'status': 'no_feedback', **summary}
    payload = exporter.csv_bytes(rows)
    fingerprint = hashlib.sha256(payload).hexdigest()
    feedback = output_dir / f"feedback-{active['version']}-{fingerprint}.csv"
    summary['feedback'] = str(feedback)
    summary['feedback_sha256'] = fingerprint
    exact = [m for m in runner.candidate_records(store)
             if m.get('kind') == 'incremental'
             and m.get('previous_version') == active['version']
             and m.get('feedback_sha256') == fingerprint]
    if exact:
        if len(exact) != 1:
            raise RuntimeError('Существуют дублирующие версии-кандидаты')
        return {'status': 'already_created', 'candidate': exact[0]['version'],
                'approved': exact[0]['approved'], **summary}
    if not execute:
        return {'status': 'ready', 'write': False, **summary}

    # Повторная проверка меток
    current_labels = dataset.read_index(client, dataset.LABEL_INDEX, max_records)
    current_reviews = dataset.read_index(client, exporter.REVIEW_INDEX, max_records)
    refreshed, fresh_provenance, _ = exporter.select_rows(
        features, current_labels, current_reviews, exporter.active_metadata(store))
    if exporter.csv_bytes(refreshed) != payload or fresh_provenance != provenance:
        raise RuntimeError('Разметка изменилась во время чтения; обучение отложено')
    if pending_candidate(store, active['version']):
        return {'status': 'pending_candidate', **summary}

    # Проверка выборки до сохранения.
    import tempfile
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(output_dir, 0o700)
    fd, temp_name = tempfile.mkstemp(prefix='.preflight-', suffix='.csv', dir=output_dir)
    try:
        with os.fdopen(fd, 'wb') as fd_out:
            fd_out.write(payload)
        parsed, _, _, csv_groups = ssh_model.read_csv(Path(temp_name), allow_synthetic=active.get("allow_synthetic", False))
        if len(parsed) != len(rows) or csv_groups & active['validation_groups']:
            raise RuntimeError('Валидация feedback.csv не пройдена')
    finally:
        Path(temp_name).unlink(missing_ok=True)

    exporter.write_files(rows, provenance, active, feedback)
    result = runner.execute(store, feedback)
    if result.get('status') != 'created':
        return {'status': result['status'], 'candidate': result.get('candidate'), **summary}
    return {'status': 'created', 'candidate': result['candidate'],
            'approved': result['approved'], **summary}


def run(args):
    store, output = Path(args.store), Path(args.output_dir)
    # Проверка версии модели.
    if exporter.active_metadata(store) is None:
        return {'status': 'no_active_model', 'message': 'Нет активной одобренной модели'}
    with cycle_lock(store, execute=args.execute):
        if exporter.active_metadata(store) is None:
            return {'status': 'no_active_model', 'message': 'Нет активной одобренной модели'}
        client = ssh_features.get_client()
        try:
            return process(client, store, output, execute=args.execute,
                           max_records=args.max_records)
        finally:
            client.close()


def main():
    p = argparse.ArgumentParser(description="Периодическое дообучение")
    p.add_argument('--store', default=ssh_model.DEFAULT_STORE)
    p.add_argument('--output-dir', default=str(DEFAULT_OUTPUT))
    p.add_argument('--max-records', type=int, default=100000)
    p.add_argument('--execute', action='store_true')
    args = p.parse_args()
    try:
        result = run(args)
        print(json.dumps(result, indent=2, ensure_ascii=False, sort_keys=True))
    except (ValueError, RuntimeError, OSError, KeyError, TypeError) as exc:
        p.exit(2, f'ОТКАЗ: {exc}\n')


if __name__ == '__main__':
    main()
