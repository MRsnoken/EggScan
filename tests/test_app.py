"""Run with temporary data, simulated discovery and no external deliveries."""

from contextlib import closing
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch


def setUpModule():
    global es
    data = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(data.cleanup)
    with patch.dict(os.environ, EGGSCAN_DATA_DIR=data.name):
        import eggscan as es
    if Path(es.DATA_DIR) != Path(data.name):
        raise RuntimeError("Tests require an isolated EggScan instance")
    es.app.config.update(TESTING=True)


def tearDownModule():
    with es.app.app_context():
        es.db.session.remove()
        es.db.engine.dispose()


class AppTests(unittest.TestCase):
    def setUp(self):
        with es.app.app_context():
            es.db.drop_all()
            es.db.create_all()
        self.client = es.app.test_client()

    def post(self, url, **fields):
        with self.client.session_transaction() as session:
            token = session["_csrf_token"]
        return self.client.post(url, data=dict(fields, csrf_token=token))

    def login(self):
        creds = dict(username="admin", password="temporary test password")
        self.client.get("/setup")
        self.assertEqual(self.post("/setup", language="sv", **creds).location, "/login")
        self.assertIn(b"Logga in", self.client.get("/login").data)
        self.assertEqual(self.post("/login", language="en", **creds).location, "/")
        self.assertEqual(self.client.get("/config_eggscan").status_code, 200)

    def test_backup_requires_admin_and_csrf(self):
        self.login()
        self.assertEqual(self.client.post("/backup_db").status_code, 400)
        with es.app.app_context():
            es.User.query.one().is_admin = False
            es.db.session.commit()
        self.assertEqual(self.post("/backup_db").status_code, 302)

    def test_database_engine_and_backup_use_the_same_sqlite(self):
        with es.app.app_context(), es.db.engine.connect() as conn:
            self.assertIs(es.db.engine.dialect.dbapi, es.sqlite3)
            self.assertEqual(conn.exec_driver_sql("PRAGMA journal_mode").scalar_one(), "wal")
            version = conn.exec_driver_sql("SELECT sqlite_version()").scalar_one()
            self.assertEqual(version, es.sqlite3.sqlite_version)
            if os.uname().machine in ("x86_64", "aarch64", "arm64"):
                self.assertGreaterEqual(tuple(map(int, version.split("."))), (3, 51, 3))

    def test_low_space_explained_in_both_languages(self):
        self.login()
        for language, message in (("en", "Not enough disk space"), ("sv", "För lite ledigt utrymme")):
            with es.app.app_context():
                es.set_setting("language", language)
            with patch.object(es, "create_backup", side_effect=es.InsufficientSpace()):
                self.assertEqual(self.post("/backup_db").status_code, 302)
            self.assertIn(message, self.client.get("/").get_data(as_text=True))
            self.assertFalse(list(Path(es.DATA_DIR).glob(".backup-*")))

    def test_backup_is_streamed_and_restorable(self):
        self.login()
        with es.app.app_context():
            es.db.session.add(es.Device(alias="Lab NAS", mac_address="02:00:00:00:00:01"))
            es.db.session.commit()
        with self.post("/backup_db") as response:
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.is_streamed)
            self.assertTrue(response.cache_control.no_store)
            self.assertEqual(list(Path(es.DATA_DIR).glob(".backup-*")), [])
            with tempfile.TemporaryDirectory() as folder:
                restored = Path(folder) / "restored.db"
                with restored.open("wb") as out:
                    for part in response.response:
                        out.write(part)
                self.assertEqual(response.content_length, restored.stat().st_size)
                with closing(sqlite3.connect(restored)) as db:
                    self.assertEqual(db.execute("SELECT alias FROM device").fetchone(), ("Lab NAS",))
                    self.assertEqual(db.execute("SELECT username FROM user").fetchone(), ("admin",))
                    self.assertEqual(db.execute("SELECT value FROM settings WHERE key='language'").fetchone(), ("en",))

    def test_failed_download_cleans_up_and_keeps_live_database(self):
        self.login()
        with patch.object(es, "create_backup", side_effect=OSError("disk full")):
            self.assertEqual(self.post("/backup_db").status_code, 302)
        self.assertEqual(list(Path(es.DATA_DIR).glob(".backup-*")), [])
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_simulated_discovery_and_notification(self):
        with es.app.app_context():
            es.db.session.add(es.SubNetwork(cidr="192.0.2.0/24", label="Lab"))
            es.db.session.commit()
            es.set_settings_bulk({
                "notify_enabled": "true", "notify_url": "json://example.invalid",
                "new_device_alert_mode": "global",
            })
        with patch.object(es.nmap, "PortScanner", autospec=True) as scanner, \
                patch.object(es.apprise.Apprise, "notify", return_value=True) as notify:
            scanner.return_value.scan.return_value = {
                "scan": {"192.0.2.2": {"addresses": {"mac": "02:00:00:00:00:01"}}}
            }
            es.nmap_scan_and_save()
            es.nmap_scan_and_save()
            notify.assert_called_once()
            self.assertIn("192.0.2.2", notify.call_args.kwargs["body"])
        with es.app.app_context():
            self.assertEqual(es.Device.query.one().ip_address, "192.0.2.2")
            self.assertEqual(es.AlertLog.query.one().status, "sent")
