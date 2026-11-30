import json
from pathlib import Path
from unittest.mock import patch
from test_full_worker_fake import worker


def test_failed_version_does_not_block_and_identical_batch_not_retrained(tmp_path):
    store = tmp_path / 'registry'
    versions = store / 'versions'
    versions.mkdir(parents=True)
    import hashlib
    payload = b'feedback A'
    meta = dict(version='v0002', kind='incremental', previous_version='v0001',
                approved=False, feedback_sha256=hashlib.sha256(payload).hexdigest())
    (versions / 'v0002.json').write_text(json.dumps(meta))
    assert worker.pending_candidate(store, 'v0001') == []
    with patch.object(worker.exporter, 'active_metadata', return_value={'version':'v0001'}), \
         patch.object(worker.dataset, 'read_index', return_value=[]), \
         patch.object(worker.exporter, 'select_rows', return_value=([{'feature_doc_id':'id'}], [], {})), \
         patch.object(worker.exporter, 'csv_bytes', return_value=payload) as csv_bytes, \
         patch.object(worker.runner, 'execute') as execute:
        for write in (False, True):
            result = worker.process(object(), store, tmp_path/'output', execute=write)
            assert result['status'] == 'already_created'
            assert result['candidate'] == 'v0002'
        execute.assert_not_called()
        assert not (tmp_path/'output').exists()
        csv_bytes.return_value = b'feedback A plus B'
        assert worker.process(object(), store, tmp_path/'output')['status'] == 'ready'
    assert (versions/'v0002.json').exists()
