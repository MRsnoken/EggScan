"""Regression tests for the installer and web snapshot code."""

from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from eggscan_backup import InsufficientSpace, create_backup, sqlite3


class BackupTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.source = Path(directory.name) / "live #1.db"
        self.target = Path(directory.name) / "backup.db"

    def test_free_space_includes_pages_still_in_wal(self):
        with closing(sqlite3.connect(self.source)) as live:
            live.execute("PRAGMA journal_mode=WAL")
            live.execute("PRAGMA wal_autocheckpoint=0")
            live.execute("CREATE TABLE device (notes BLOB)")
            live.execute("INSERT INTO device VALUES (zeroblob(2097152))")
            live.commit()
            with patch("eggscan_backup.shutil.disk_usage", return_value=SimpleNamespace(free=9*1024**2)):
                with self.assertRaises(InsufficientSpace):
                    create_backup(self.source, self.target)
            self.assertFalse(self.target.exists())
            self.assertEqual(live.execute("SELECT length(notes) FROM device").fetchone(), (2097152,))

    def test_two_writers_and_snapshot_while_reader_is_open(self):
        def write_batch(start):
            with closing(sqlite3.connect(self.source, timeout=5)) as writer:
                for n in range(start, start + 40):
                    writer.execute("INSERT INTO device VALUES (?)", (n,))
                    writer.commit()

        with closing(sqlite3.connect(self.source)) as reader:
            reader.execute("PRAGMA journal_mode=WAL")
            reader.execute("CREATE TABLE device (id INTEGER PRIMARY KEY)")
            reader.execute("BEGIN")
            count = "SELECT count(*) FROM device"
            self.assertEqual(reader.execute(count).fetchone(), (0,))
            with ThreadPoolExecutor(max_workers=2) as pool:
                jobs = [pool.submit(write_batch, i) for i in (1, 41)]
                for job in jobs:
                    job.result(timeout=15)
            self.assertEqual(reader.execute(count).fetchone(), (0,))
            create_backup(self.source, self.target)
            reader.rollback()
            self.assertEqual(reader.execute(count).fetchone(), (80,))
        with closing(sqlite3.connect(self.target)) as copy:
            self.assertEqual(copy.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(copy.execute(count).fetchone(), (80,))
            self.assertEqual(copy.execute("PRAGMA journal_mode").fetchone(), ("delete",))

    def test_committed_wal_changes_survive_without_sidecars(self):
        with closing(sqlite3.connect(self.source)) as live:
            live.execute("PRAGMA journal_mode=WAL")
            live.execute("PRAGMA wal_autocheckpoint=0")
            live.execute("CREATE TABLE device (alias TEXT)")
            live.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            live.execute("INSERT INTO device VALUES ('NAS')")
            live.commit()
            self.assertGreater(Path(str(self.source) + "-wal").stat().st_size, 0)
            live.execute("INSERT INTO device VALUES ('uncommitted')")
            create_backup(self.source, self.target)
            with closing(sqlite3.connect(self.target.as_uri() + "?immutable=1", uri=True)) as restored:
                self.assertEqual(restored.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
                self.assertEqual(restored.execute("SELECT alias FROM device").fetchall(), [("NAS",)])
            self.assertEqual(live.execute("PRAGMA journal_mode").fetchone(), ("wal",))
            self.assertEqual(self.target.stat().st_mode & 0o077, 0)

    def test_bad_input_never_produces_a_download(self):
        with self.assertRaises(sqlite3.Error):
            create_backup(self.source, self.target)
        self.assertFalse(self.source.exists())
        self.source.write_bytes(b"not a database")
        with self.assertRaises(sqlite3.Error):
            create_backup(self.source, self.target)
        self.assertFalse(self.target.exists())

    def test_existing_backup_is_never_overwritten(self):
        with closing(sqlite3.connect(self.source)) as live:
            live.execute("CREATE TABLE device (alias TEXT)")
        self.target.write_bytes(b"saved copy")
        with self.assertRaises(FileExistsError):
            create_backup(self.source, self.target)
        self.assertEqual(self.target.read_bytes(), b"saved copy")
