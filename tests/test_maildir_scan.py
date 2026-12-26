import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from test_domain_routing import app
from api.services.maildir_scan import MaildirScan


class MaildirScanTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "maildata"
        self.root.mkdir()
        self.scan = MaildirScan(self.root)

    def delivery(self, domain="example.test", local="first", folder="new", name="msg"):
        path = self.root / domain / local / "Maildir" / folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"Subject: Delivery\n\nFixture")
        # Make metadata changes deterministic on filesystems with coarse timestamps.
        stamp = path.parent.stat().st_mtime_ns + 2_000_000_000
        os.utime(path.parent, ns=(stamp, stamp))
        return path

    def acknowledge(self, include_cur=True):
        changes, files = self.scan.discover(include_cur)
        self.scan.acknowledge(changes, set())
        return files

    def test_bootstrap_and_incremental_scan_skip_unchanged_leaf_listings(self):
        first = self.delivery()
        existing = self.delivery(local="already-used")
        self.assertCountEqual(self.acknowledge(), [first, existing])
        after = self.delivery(local="already-used", name="next")
        real_scandir = os.scandir
        with patch("api.services.maildir_scan.os.scandir", wraps=real_scandir) as scan:
            self.assertCountEqual(self.acknowledge(include_cur=False), [after, existing])
            scan.assert_called_once_with(os.fspath(after.parent))
        with patch("api.services.maildir_scan.os.scandir", wraps=real_scandir) as scan:
            self.assertEqual(self.acknowledge(), [])
            scan.assert_not_called()

    def test_discovers_new_domains_and_mailboxes_and_prioritizes_new(self):
        self.assertEqual(self.acknowledge(), [])
        cur = self.delivery(folder="cur")
        first = self.delivery(domain="a.example.test")
        self.assertEqual(self.acknowledge(), [first, cur])
        second = self.delivery(domain="a.example.test", local="second")
        self.assertEqual(self.acknowledge(), [second])

    def test_failed_folder_retries_and_change_during_ingest_is_not_lost(self):
        first = self.delivery()
        changes, paths = self.scan.discover(True)
        self.assertEqual(paths, [first])
        self.scan.acknowledge(changes, {os.fspath(first.parent)})
        changes, paths = self.scan.discover(True)
        self.assertEqual(paths, [first])
        second = self.delivery(name="late")
        self.scan.acknowledge(changes, set())
        self.assertCountEqual(self.acknowledge(), [first, second])

    def test_index_failure_keeps_folders_dirty(self):
        first = self.delivery()
        usage = type("Usage", (), {"free": 3 * 1024**3})()
        with patch.object(app.shutil, "disk_usage", return_value=usage), \
             patch.object(app, "_ingest_paths", side_effect=sqlite3.OperationalError("fixture")):
            with self.assertRaises(sqlite3.OperationalError):
                app.ingest_once(self.scan)
        self.assertEqual(self.acknowledge(), [first])

    def test_ownership_uses_deepest_managed_suffix(self):
        with sqlite3.connect(":memory:") as db:
            db.row_factory = sqlite3.Row
            db.execute("create table mail_domains(domain text primary key, project_id text, enabled integer)")
            db.executemany("insert into mail_domains values(?,?,?)", [
                ("example.test", "parent", 1), ("child.example.test", "child", 0),
            ])
            self.assertEqual(app._delivery_domain_owner(db, "u@deep.child.example.test"),
                             ("child.example.test", "child"))
            self.assertEqual(app._delivery_domain_owner(db, "u@another.example.test"), ("example.test", "parent"))
            self.assertEqual(app._delivery_domain_owner(db, "u@notexample.test"), (None, None))
            self.assertEqual(app._delivery_domain_owner(db, "invalid"), (None, None))
