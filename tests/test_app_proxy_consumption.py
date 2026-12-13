"""17.4: a consumed authorization must stay consumed, including across processes."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CORE = Path(__file__).resolve().parents[1] / "core"
sys.path.insert(0, str(CORE))

import app_proxy_consumption as store_mod
if __package__:
    from .proxy_fixtures import FixtureStore
else:
    from proxy_fixtures import FixtureStore


class ConsumptionTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.directory = self.root / "consumed"
        self.store = FixtureStore(self.directory)

    @unittest.skipIf(os.name == "posix", "requires a host without POSIX permissions")
    def test_unsupported_permissions_cannot_consume_an_authorization(self):
        with self.assertRaises(store_mod.ConsumptionError) as caught:
            store_mod.ConsumptionStore(self.directory).consume("auth-demo", session_id="one")
        self.assertEqual(caught.exception.code, "record_path_unsafe")
        self.assertFalse(self.directory.exists())

    def test_first_claim_wins_and_the_second_is_refused(self):
        record = self.store.consume("auth-fixture-1", session_id="session-a")
        self.assertEqual(record["authorization_id"], "auth-fixture-1")
        self.assertEqual(self.store.state("auth-fixture-1"), "consumed")
        with self.assertRaises(store_mod.ConsumptionError) as caught:
            self.store.consume("auth-fixture-1", session_id="session-b")
        self.assertEqual(caught.exception.code, "already_consumed")

    def test_claim_survives_a_new_store_instance(self):
        self.store.consume("auth-fixture-2", session_id="session-a")
        restarted = FixtureStore(self.directory)
        self.assertEqual(restarted.state("auth-fixture-2"), "consumed")
        with self.assertRaises(store_mod.ConsumptionError):
            restarted.consume("auth-fixture-2", session_id="session-c")

    def test_a_second_process_cannot_reuse_the_grant(self):
        self.store.consume("auth-fixture-3", session_id="session-a")
        code = (
            "import sys; sys.path.insert(0, %r);"
            "sys.path.insert(0, %r);"
            "from proxy_fixtures import FixtureStore;"
            "s = FixtureStore(%r);"
            "s.consume('auth-fixture-3', session_id='other-process')\n"
        ) % (str(CORE), str(CORE.parent / "tests"), str(self.directory))
        result = subprocess.run([sys.executable, "-E", "-X", "utf8", "-c", code], capture_output=True,
                                encoding="utf-8", timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already_consumed", result.stderr)

    def test_two_processes_racing_have_exactly_one_winner(self):
        code = (
            "import sys; sys.path.insert(0, %r);"
            "sys.path.insert(0, %r);"
            "from proxy_fixtures import FixtureStore;"
            "s = FixtureStore(%r);"
            "s.consume('auth-race', session_id=sys.argv[1]);"
            "print('won')\n"
        ) % (str(CORE), str(CORE.parent / "tests"), str(self.directory))
        procs = [subprocess.Popen([sys.executable, "-E", "-X", "utf8", "-c", code, f"p{i}"],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8")
                 for i in range(4)]
        results = []
        for proc in procs:
            out, err = proc.communicate(timeout=30)
            results.append((proc.returncode, out, err))
        winners = [r for r in results if r[0] == 0]
        self.assertEqual(len(winners), 1, results)
        self.assertIn("won", winners[0][1])
        for code_value, _, err in results:
            if code_value != 0:
                self.assertIn("already_consumed", err)

    def test_corrupt_record_is_reported_not_ignored(self):
        path = self.store.record_path("auth-fixture-4")
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(store_mod.ConsumptionError) as caught:
            self.store.state("auth-fixture-4")
        self.assertEqual(caught.exception.code, "record_invalid")
        with self.assertRaises(store_mod.ConsumptionError):
            self.store.consume("auth-fixture-4", session_id="session-a")

    def test_record_for_a_different_identifier_is_invalid(self):
        path = self.store.record_path("auth-fixture-5")
        path.write_text(json.dumps({"authorization_id": "someone-else"}), encoding="utf-8")
        with self.assertRaises(store_mod.ConsumptionError) as caught:
            self.store.state("auth-fixture-5")
        self.assertEqual(caught.exception.code, "record_invalid")

    def test_identifier_never_appears_in_the_path(self):
        path = self.store.record_path("../../escape/../../auth")
        self.assertEqual(path.parent, self.directory)
        self.assertNotIn("escape", path.name)
        self.assertEqual(len(path.stem), 64)

    @unittest.skipUnless(os.name == "posix", "requires POSIX mode bits")
    def test_world_readable_directory_is_refused(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        os.chmod(self.directory, 0o755)
        with self.assertRaises(store_mod.ConsumptionError) as caught:
            self.store.record_path("auth-fixture-6")
        self.assertEqual(caught.exception.code, "record_path_unsafe")

    def test_symlinked_directory_is_refused(self):
        real = self.root / "real"
        real.mkdir()
        os.chmod(real, 0o700)
        link = self.root / "link"
        link.symlink_to(real)
        store = store_mod.ConsumptionStore(link)
        with self.assertRaises(store_mod.ConsumptionError) as caught:
            store.record_path("auth-fixture-7")
        self.assertEqual(caught.exception.code, "record_path_unsafe")

    def test_symlinked_record_is_refused(self):
        target = self.root / "elsewhere.json"
        target.write_text(json.dumps({"authorization_id": "auth-fixture-8"}), encoding="utf-8")
        path = self.store.record_path("auth-fixture-8")
        path.symlink_to(target)
        with self.assertRaises(store_mod.ConsumptionError) as caught:
            self.store.state("auth-fixture-8")
        self.assertEqual(caught.exception.code, "record_invalid")

    @unittest.skipUnless(os.name == "posix", "requires POSIX directory write permissions")
    def test_unwritable_directory_blocks_the_claim(self):
        self.directory.mkdir(parents=True)
        os.chmod(self.directory, 0o500)
        self.addCleanup(os.chmod, self.directory, 0o700)
        with self.assertRaises(store_mod.ConsumptionError) as caught:
            self.store.consume("auth-fixture-9", session_id="session-a")
        self.assertEqual(caught.exception.code, "record_unavailable")

    def test_empty_identifier_is_refused(self):
        for value in ("", None, 42):
            with self.subTest(value=value), self.assertRaises(store_mod.ConsumptionError):
                self.store.record_path(value)

    def test_failed_start_does_not_release_the_claim(self):
        self.store.consume("auth-fixture-10", session_id="session-a")
        # A later failure is irrelevant: nothing in this module deletes records.
        with self.assertRaises(store_mod.ConsumptionError):
            self.store.consume("auth-fixture-10", session_id="session-a-retry")
        self.assertEqual(self.store.state("auth-fixture-10"), "consumed")


if __name__ == "__main__":
    unittest.main()
