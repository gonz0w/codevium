# SPDX-License-Identifier: BSD-3-Clause
"""Real embedded transactions; synthetic content and effects; no product driver."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest


def content_id(data):
    return hashlib.sha256(b'blob/v1\0' + data).hexdigest()


class ClosingConnection(sqlite3.Connection):
    def __exit__(self, *arguments):
        try:
            return super().__exit__(*arguments)
        finally:
            self.close()


def connect(name):
    connection = sqlite3.connect(name, timeout=5, isolation_level=None, factory=ClosingConnection)
    connection.execute('PRAGMA foreign_keys=ON')
    connection.execute('PRAGMA synchronous=FULL')
    return connection


def initialize(name):
    with connect(name) as db:
        assert db.execute('PRAGMA journal_mode=WAL').fetchone()[0] == 'wal'
        db.executescript('''
            CREATE TABLE metadata(singleton INTEGER PRIMARY KEY CHECK(singleton=1), generation INTEGER, budget INTEGER, schema_version INTEGER, mirror INTEGER, policy_epoch INTEGER, trust_epoch INTEGER);
            INSERT INTO metadata VALUES(1,0,2,1,0,1,1);
            CREATE TABLE blobs(id TEXT PRIMARY KEY, data BLOB NOT NULL);
            CREATE TABLE revisions(id TEXT PRIMARY KEY, blob_id TEXT REFERENCES blobs(id));
            CREATE TABLE accepted(singleton INTEGER PRIMARY KEY, revision_id TEXT REFERENCES revisions(id));
            CREATE TABLE operations(id TEXT PRIMARY KEY, parameters TEXT NOT NULL, status TEXT NOT NULL, recovery_blob TEXT REFERENCES blobs(id));
            CREATE TABLE active_work(id TEXT PRIMARY KEY, checkpoint_blob TEXT REFERENCES blobs(id));
            CREATE TABLE requests(id TEXT PRIMARY KEY, parameters TEXT NOT NULL, generation INTEGER NOT NULL);
        ''')
        blob = publish(db, b'old source')
        db.execute('INSERT INTO revisions VALUES(?,?)', ('old', blob))
        db.execute('INSERT INTO accepted VALUES(1,?)', ('old',))


def publish(db, data):
    identity = content_id(data)
    db.execute('INSERT OR IGNORE INTO blobs VALUES(?,?)', (identity, data))
    if db.execute('SELECT data FROM blobs WHERE id=?', (identity,)).fetchone()[0] != data:
        raise ValueError('content identity mismatch')
    return identity


def accept(name, expected_generation, blob, request='request-A', stop=None, expected_policy=1, expected_trust=1):
    db = connect(name)
    try:
        db.execute('BEGIN IMMEDIATE')
        generation, budget, schema, mirror, policy, trust = db.execute('SELECT generation,budget,schema_version,mirror,policy_epoch,trust_epoch FROM metadata').fetchone()
        if mirror or schema != 1:
            raise ValueError('replica or unsupported schema cannot accept work')
        previous = db.execute('SELECT parameters,generation FROM requests WHERE id=?', (request,)).fetchone()
        if previous:
            if previous[0] != blob:
                raise ValueError('request identity reused')
            db.execute('COMMIT')
            return previous[1]
        if generation != expected_generation or budget < 1 or policy != expected_policy or trust != expected_trust:
            raise ValueError('stale view/policy/trust or exhausted budget')
        db.execute('INSERT INTO revisions VALUES(?,?)', ('revision-' + request, blob))
        db.execute('UPDATE accepted SET revision_id=?', ('revision-' + request,))
        db.execute('INSERT INTO operations VALUES(?,?,?,?)', ('operation-' + request, blob, 'intent', blob))
        db.execute('UPDATE metadata SET generation=generation+1,budget=budget-1')
        db.execute('INSERT INTO requests VALUES(?,?,?)', (request, blob, generation+1))
        if stop:
            stop('before-commit')
        db.execute('COMMIT')
        if stop:
            stop('after-commit')
        return generation + 1
    except BaseException:
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise
    finally:
        db.close()


def export_bundle(name):
    with connect(name) as db:
        db.execute('BEGIN')
        generation, schema, policy, trust = db.execute('SELECT generation,schema_version,policy_epoch,trust_epoch FROM metadata').fetchone()
        if schema != 1:
            raise ValueError('unsupported snapshot schema')
        bundle = {'authority': 'authority-A', 'generation': generation, 'schema': schema, 'policy_epoch': policy, 'trust_epoch': trust,
                  'blobs': {row[0]: bytes(row[1]).hex() for row in db.execute('SELECT id,data FROM blobs ORDER BY id')},
                  'revisions': list(db.execute('SELECT id,blob_id FROM revisions ORDER BY id')),
                  'accepted': db.execute('SELECT revision_id FROM accepted').fetchone()[0],
                  'operations': list(db.execute('SELECT id,parameters,status,recovery_blob FROM operations ORDER BY id'))}
        db.execute('COMMIT')
        return bundle


def import_bundle(name, bundle):
    if bundle['authority'] != 'authority-A' or bundle['schema'] != 1:
        raise ValueError('wrong source authority or snapshot schema')
    for identity, encoded in bundle['blobs'].items():
        if content_id(bytes.fromhex(encoded)) != identity:
            raise ValueError('corrupt transferred content')
    db = connect(name)
    try:
        db.execute('BEGIN IMMEDIATE')
        generation, mirror = db.execute('SELECT generation,mirror FROM metadata').fetchone()
        if not mirror or bundle['generation'] <= generation:
            raise ValueError('not a newer replica snapshot')
        for encoded in bundle['blobs'].values():
            publish(db, bytes.fromhex(encoded))
        for revision in bundle['revisions']:
            existing = db.execute('SELECT blob_id FROM revisions WHERE id=?', (revision[0],)).fetchone()
            if existing and existing[0] != revision[1]:
                raise ValueError('immutable revision changed')
            db.execute('INSERT OR IGNORE INTO revisions VALUES(?,?)', revision)
        db.execute('UPDATE accepted SET revision_id=?', (bundle['accepted'],))
        for operation in bundle['operations']:
            previous = db.execute('SELECT parameters,recovery_blob FROM operations WHERE id=?',(operation[0],)).fetchone()
            if previous and previous != (operation[1],operation[3]):
                raise ValueError('immutable operation identity changed')
            db.execute('INSERT OR REPLACE INTO operations VALUES(?,?,?,?)', operation)
        db.execute('UPDATE metadata SET generation=?,policy_epoch=?,trust_epoch=?', (bundle['generation'],bundle['policy_epoch'],bundle['trust_epoch']))
        db.execute('COMMIT')
    except BaseException:
        if db.in_transaction:
            db.execute('ROLLBACK')
        raise
    finally:
        db.close()


class Storage(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.database = self.root / 'state.db'
        initialize(self.database)
        with connect(self.database) as db:
            self.new_blob = publish(db, b'new source')

    def test_dangling_revision_rolls_back_entire_acceptance(self):
        with self.assertRaises(sqlite3.IntegrityError):
            accept(self.database, 0, 'missing-content')
        with connect(self.database) as db:
            self.assertEqual(db.execute('SELECT generation,budget FROM metadata').fetchone(), (0,2))
            self.assertEqual(db.execute('SELECT revision_id FROM accepted').fetchone()[0], 'old')
            self.assertEqual(db.execute('SELECT count(*) FROM operations').fetchone()[0], 0)

    def test_concurrent_acceptance_has_one_linearization_point(self):
        barrier, outcomes, lock = threading.Barrier(2), [], threading.Lock()
        def writer(request):
            barrier.wait(timeout=3)
            try:
                result = accept(self.database, 0, self.new_blob, request)
            except ValueError:
                result = 'stale'
            with lock:
                outcomes.append(result)
        workers = [threading.Thread(target=writer, args=(name,)) for name in ('A','B')]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=6)
            self.assertFalse(worker.is_alive())
        self.assertCountEqual(outcomes, [1,'stale'])
        with connect(self.database) as db:
            self.assertEqual(db.execute('SELECT generation,budget FROM metadata').fetchone(), (1,1))
            self.assertEqual(db.execute('SELECT count(*) FROM operations').fetchone()[0], 1)

    def test_duplicate_request_preserves_budget_and_rejects_changed_payload(self):
        self.assertEqual(accept(self.database, 0, self.new_blob), 1)
        self.assertEqual(accept(self.database, 0, self.new_blob), 1)
        with self.assertRaises(ValueError):
            accept(self.database, 1, content_id(b'old source'))
        with connect(self.database) as db:
            self.assertEqual(db.execute('SELECT budget FROM metadata').fetchone()[0], 1)

    def test_policy_and_trust_are_rechecked_inside_acceptance_transaction(self):
        for column in ('policy_epoch','trust_epoch'):
            with self.subTest(column=column):
                database = self.root / (column + '.db')
                initialize(database)
                with connect(database) as db:
                    blob = publish(db,b'verified candidate')
                    # The caller validated evidence at epoch 1; authority changes before commit.
                    db.execute('UPDATE metadata SET '+column+'=2')
                with self.assertRaises(ValueError):
                    accept(database,0,blob,expected_policy=1,expected_trust=1)
                with connect(database) as db:
                    self.assertEqual(db.execute('SELECT generation,budget FROM metadata').fetchone(),(0,2))
                    self.assertEqual(db.execute('SELECT count(*) FROM operations').fetchone()[0],0)

    def test_killed_writer_before_and_after_commit(self):
        for point in ('before-commit','after-commit'):
            with self.subTest(point=point):
                database = self.root / (point + '.db')
                initialize(database)
                with connect(database) as db:
                    blob = publish(db, b'new source')
                process = subprocess.Popen([sys.executable,__file__,'--worker',str(database),'--stop',point],
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    # Process watchdog bounds a failed checkpoint independently of readline.
                    watchdog = threading.Timer(5, process.kill)
                    watchdog.start()
                    self.assertEqual(process.stdout.readline().strip(), point)
                    process.kill()
                    process.communicate(timeout=5)
                finally:
                    watchdog.cancel()
                    watchdog.join(timeout=1)
                    if process.poll() is None:
                        process.kill()
                        process.communicate(timeout=5)
                with connect(database) as db:
                    after = point == 'after-commit'
                    self.assertEqual(db.execute('SELECT generation,budget FROM metadata').fetchone(), (int(after),2-int(after)))
                    self.assertEqual(db.execute('SELECT count(*) FROM operations').fetchone()[0], int(after))
                    payload = db.execute('SELECT data FROM blobs JOIN revisions ON blobs.id=revisions.blob_id JOIN accepted ON revisions.id=accepted.revision_id').fetchone()[0]
                    self.assertEqual(payload, b'new source' if after else b'old source')
                    self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0], 'ok')

    def test_backup_restore_preserves_source_and_unfinished_effects(self):
        accept(self.database, 0, self.new_blob)
        backup = self.root / 'backup.db'
        with connect(self.database) as source, connect(backup) as destination:
            source.backup(destination)
        with connect(backup) as restored:
            self.assertEqual(restored.execute('SELECT status,recovery_blob FROM operations').fetchone(), ('intent',self.new_blob))
            payload = restored.execute('SELECT data FROM blobs WHERE id=?',(self.new_blob,)).fetchone()[0]
            self.assertEqual(content_id(payload),self.new_blob)
            self.assertEqual(restored.execute('SELECT generation,budget FROM metadata').fetchone(),(1,1))

    def test_gc_preserves_active_and_operation_roots(self):
        with connect(self.database) as db:
            pending = publish(db,b'pending recovery')
            checkpoint = publish(db,b'active checkpoint')
            orphan = publish(db,b'unreferenced')
            db.execute('INSERT INTO operations VALUES(?,?,?,?)',('pending','parameters','unknown',pending))
            db.execute('INSERT INTO active_work VALUES(?,?)',('work',checkpoint))
            db.execute('DELETE FROM blobs WHERE NOT EXISTS(SELECT 1 FROM revisions WHERE blob_id=blobs.id) AND NOT EXISTS(SELECT 1 FROM operations WHERE recovery_blob=blobs.id) AND NOT EXISTS(SELECT 1 FROM active_work WHERE checkpoint_blob=blobs.id)')
            ids = {row[0] for row in db.execute('SELECT id FROM blobs')}
            self.assertIn(pending,ids)
            self.assertIn(checkpoint,ids)
            self.assertIn(content_id(b'old source'),ids)
            self.assertNotIn(orphan,ids)

    def test_snapshot_replication_validates_content_and_cannot_write(self):
        accept(self.database,0,self.new_blob)
        mirror = self.root / 'mirror.db'
        initialize(mirror)
        with connect(mirror) as db:
            db.execute('UPDATE metadata SET mirror=1')
        bundle = export_bundle(self.database)
        damaged = json.loads(json.dumps(bundle))
        damaged['blobs'][self.new_blob] = b'substituted'.hex()
        with self.assertRaises(ValueError):
            import_bundle(mirror,damaged)
        import_bundle(mirror,bundle)
        with self.assertRaises(ValueError):
            import_bundle(mirror,bundle)
        with self.assertRaises(ValueError):
            accept(mirror,1,self.new_blob,'mirror-write')
        with connect(mirror) as db:
            self.assertEqual(db.execute('SELECT status FROM operations').fetchone()[0],'intent')

    def test_failed_migration_is_atomic(self):
        with connect(self.database) as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute("ALTER TABLE operations ADD COLUMN reason TEXT NOT NULL DEFAULT ''")
            db.execute('UPDATE metadata SET schema_version=2')
            db.execute('ROLLBACK')
            self.assertEqual(db.execute('SELECT schema_version FROM metadata').fetchone()[0],1)
            self.assertNotIn('reason',[row[1] for row in db.execute('PRAGMA table_info(operations)')])

    def test_new_schema_requires_an_upgraded_reader(self):
        with connect(self.database) as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute("ALTER TABLE operations ADD COLUMN reason TEXT NOT NULL DEFAULT ''")
            db.execute('UPDATE metadata SET schema_version=2')
            db.execute('COMMIT')
        with self.assertRaises(ValueError):
            accept(self.database,0,self.new_blob)
        with self.assertRaises(ValueError):
            export_bundle(self.database)

    def test_replication_rejects_changed_operation_identity_atomically(self):
        accept(self.database,0,self.new_blob)
        mirror = self.root / 'mirror.db'
        initialize(mirror)
        with connect(mirror) as db:
            db.execute('UPDATE metadata SET mirror=1')
        import_bundle(mirror,export_bundle(self.database))
        accept(self.database,1,self.new_blob,'next-request')
        changed = export_bundle(self.database)
        changed['operations'] = [list(row) for row in changed['operations']]
        next(row for row in changed['operations'] if row[0]=='operation-request-A')[1] = 'changed operation parameters'
        with self.assertRaises(ValueError):
            import_bundle(mirror,changed)
        with connect(mirror) as db:
            self.assertEqual(db.execute('SELECT generation FROM metadata').fetchone()[0],1)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--worker')
    parser.add_argument('--stop')
    parser.add_argument('--report')
    args = parser.parse_args()
    if args.worker:
        def stop(point):
            if point == args.stop:
                print(point,flush=True)
                threading.Event().wait()
        accept(args.worker,0,content_id(b'new source'),stop=stop)
    else:
        pins = json.loads(Path(__file__).with_name('pins.json').read_text())
        with connect(':memory:') as probe:
            identity = probe.execute('SELECT sqlite_source_id()').fetchone()[0]
        if platform.python_version() != pins['python'] or sqlite3.sqlite_version != pins['sqlite'] or identity != pins['sqlite_source_id']:
            sys.exit('Research Python/SQLite runtime does not match recorded pins.')
        class RecordedResult(unittest.TextTestResult):
            def __init__(self,*arguments,**options):
                super().__init__(*arguments,**options)
                self.passed = []
            def addSuccess(self,test):
                super().addSuccess(test)
                self.passed.append(test.id())
        runner = unittest.TextTestRunner(verbosity=2,resultclass=RecordedResult)
        result = runner.run(unittest.defaultTestLoader.loadTestsFromTestCase(Storage))
        report = {'python':platform.python_version(),'sqlite':sqlite3.sqlite_version,'sqlite_source_id':identity,
                  'passed':result.passed,'success':result.wasSuccessful(),'skipped':len(result.skipped)}
        if args.report:
            Path(args.report).write_text(json.dumps(report,indent=2)+'\n')
        sys.exit(0 if result.wasSuccessful() and not result.skipped else 1)
