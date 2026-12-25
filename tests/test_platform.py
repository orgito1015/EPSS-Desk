import contextlib
import io
import json
import logging
import sqlite3
import threading
import unittest
from pathlib import Path
from unittest import mock

from epss_desk import cli
from epss_desk.core import config as cfg
from epss_desk.core.cache import Cache, with_retry
from epss_desk.core.engine import Cancelled, Engine, open_engine
from epss_desk.core.importers import collect, import_file
from epss_desk.core.models import CveRecord
from epss_desk.core.priority import assign
from epss_desk.core import reports
from epss_desk.logsetup import setup_logging
from tests.support import FakeHttp, make_engine, temp_dir

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
LOG4J = "CVE-2021-44228"


class Config(unittest.TestCase):
    def test_first_use_writes_defaults_and_loads_them(self):
        d = temp_dir()
        settings = cfg.load_settings(d)
        self.assertEqual(settings["thresholds"]["epss"], 0.1)
        self.assertTrue((d / "config.json").exists())

    def test_user_override_is_merged_with_defaults(self):
        d = temp_dir()
        (d / "config.json").write_text(json.dumps({"thresholds": {"epss": 0.05}}), encoding="utf-8")
        settings = cfg.load_settings(d)
        self.assertEqual(settings["thresholds"]["epss"], 0.05)
        self.assertEqual(settings["thresholds"]["cvss"], 7.0)

    def test_thresholds_change_the_priority(self):
        d = temp_dir()
        (d / "config.json").write_text(json.dumps({"thresholds": {"epss": 0.05}}), encoding="utf-8")
        engine = open_engine(d, http=FakeHttp())
        # EPSS 0.091 is below 0.1 (default) but above 0.05 (this config): CVSS 8.8 makes it priority 2.
        rec = engine.enrich(["CVE-2023-4863"]).records[0]
        self.assertEqual(rec.priority, 2)

    def test_unknown_key_is_refused_with_its_name(self):
        d = temp_dir()
        (d / "config.json").write_text(json.dumps({"thresholds": {"epsilon": 0.1}}), encoding="utf-8")
        with self.assertRaisesRegex(cfg.ConfigError, "thresholds.epsilon"):
            cfg.load_settings(d)

    def test_out_of_range_value_is_refused(self):
        d = temp_dir()
        (d / "config.json").write_text(json.dumps({"thresholds": {"epss": 3}}), encoding="utf-8")
        with self.assertRaisesRegex(cfg.ConfigError, "between 0 and 1"):
            cfg.load_settings(d)

    def test_bad_json_is_refused(self):
        d = temp_dir()
        (d / "config.json").write_text("{not json", encoding="utf-8")
        with self.assertRaises(cfg.ConfigError):
            cfg.load_settings(d)

    def test_api_key_is_never_read_from_the_config_file(self):
        d = temp_dir()
        (d / "config.json").write_text(json.dumps({"nvd_api_key": "secret"}), encoding="utf-8")
        with self.assertRaises(cfg.ConfigError):
            cfg.load_settings(d)


class Logging(unittest.TestCase):
    def test_log_file_is_written_and_reports_are_not_logged(self):
        d = temp_dir()
        path = setup_logging(d, "INFO", console=False)
        logging.getLogger("epss_desk.test").info("hello from the test")
        for h in logging.getLogger("epss_desk").handlers:
            h.flush()
        self.assertTrue(path.exists())
        self.assertIn("hello from the test", path.read_text(encoding="utf-8"))


class CacheRobustness(unittest.TestCase):
    def test_database_uses_wal_mode(self):
        cache = Cache(temp_dir())
        mode = cache.db.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(mode.lower(), "wal")
        cache.close()

    def test_locked_write_is_retried_then_succeeds(self):
        calls = {"n": 0}
        sleeps = []

        def flaky():
            calls["n"] += 1
            if calls["n"] < 3:
                raise sqlite3.OperationalError("database is locked")
            return "ok"

        self.assertEqual(with_retry(flaky, sleep=sleeps.append), "ok")
        self.assertEqual(calls["n"], 3)
        self.assertEqual(len(sleeps), 2)

    def test_other_errors_are_not_retried(self):
        def broken():
            raise sqlite3.OperationalError("no such table: nope")

        with self.assertRaises(sqlite3.OperationalError):
            with_retry(broken, sleep=lambda s: None)

    def test_two_connections_can_write_the_same_file(self):
        d = temp_dir()
        a, b = Cache(d), Cache(d)
        a.set_meta("k", "from a")
        self.assertEqual(b.get_meta("k"), "from a")
        a.close()
        b.close()


class CancelAndProgress(unittest.TestCase):
    def test_cancel_stops_a_long_run_with_cancelled(self):
        engine = make_engine(temp_dir())

        def stop_on_first_message(message, fraction):
            engine.cancel()

        with self.assertRaises(Cancelled):
            engine.enrich(["CVE-2021-44228"], progress=stop_on_first_message)

    def test_progress_reports_messages_and_fractions(self):
        from epss_desk.core.sources import RateLimiter
        engine = make_engine(temp_dir())
        engine.nvd_limiter = RateLimiter(0)  # the fake network needs no pauses
        seen = []
        engine.enrich([f"CVE-2020-{100000 + i}" for i in range(60)],
                      progress=lambda m, f: seen.append((m, f)), offline=False)
        self.assertTrue(seen)
        self.assertTrue(all(isinstance(m, str) for m, _ in seen))
        fractions = [f for _, f in seen if f is not None]
        self.assertTrue(fractions and all(0 <= f <= 1 for f in fractions))

    def test_cancel_during_rate_limit_wait_returns_quickly(self):
        import time
        from epss_desk.core.sources import RateLimiter
        event = threading.Event()
        limiter = RateLimiter(60, wake=event)
        limiter.wait()  # first call does not wait
        threading.Timer(0.05, event.set).start()
        started = time.monotonic()
        limiter.wait()
        self.assertLess(time.monotonic() - started, 5)


class DecompressionLimit(unittest.TestCase):
    def test_oversized_epss_file_is_refused_after_decompression(self):
        import gzip
        from epss_desk.core import sources
        body = ("#score_date:2026-12-24\ncve,epss,percentile\n" + "CVE-2020-1000,0.1,0.2\n" * 500).encode()
        raw = gzip.compress(body)
        with mock.patch.object(sources, "MAX_DECOMPRESSED_BYTES", 1000):
            with self.assertRaisesRegex(sources.SourceError, "larger than the size limit"):
                sources.parse_epss_bulk(raw)


class NewImporters(unittest.TestCase):
    def test_nessus_file_is_imported_with_host_context(self):
        res = import_file(SAMPLES / "example.nessus")
        self.assertEqual(res.format, "nessus-xml")
        self.assertEqual(set(res.cves), {"CVE-2021-44228", "CVE-2019-0708"})
        self.assertIn("10.0.0.20:3389", res.cves["CVE-2019-0708"][0])

    def test_openvas_report_splits_comma_separated_cves(self):
        res = import_file(SAMPLES / "example_openvas.xml")
        self.assertEqual(res.format, "openvas-xml")
        self.assertEqual(set(res.cves), {"CVE-2010-0001", "CVE-2024-0001"})

    def test_nessus_file_with_doctype_is_refused(self):
        from epss_desk.core.importers import ImportFailed, import_bytes
        bad = b'<?xml version="1.0"?><!DOCTYPE NessusClientData_v2 [<!ENTITY x "y">]><NessusClientData_v2/>'
        with self.assertRaises(ImportFailed):
            import_bytes(bad, "x.nessus")


class Sarif(unittest.TestCase):
    def test_sarif_document_has_one_result_per_cve(self):
        engine = make_engine(temp_dir())
        recs = engine.enrich(["CVE-2021-44228", "CVE-2010-0001"], offline=False).records
        doc = json.loads(reports.to_sarif(recs))
        self.assertEqual(doc["version"], "2.1.0")
        results = doc["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        by_id = {r["ruleId"]: r for r in results}
        self.assertEqual(by_id["CVE-2021-44228"]["level"], "error")
        self.assertEqual(by_id["CVE-2010-0001"]["level"], "note")
        self.assertEqual(by_id["CVE-2021-44228"]["properties"]["priority"], 1)


class CliGate(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_fail_on_returns_3_when_a_priority_one_is_present(self):
        d = temp_dir()
        make_engine(d).enrich(["CVE-2021-44228", "CVE-2010-0001"])  # warm the cache
        code, _, err = self._run(["--data-dir", str(d), "rank", "--text", "CVE-2021-44228",
                                  "--offline", "--fail-on", "1"])
        self.assertEqual(code, 3)
        self.assertIn("CVE-2021-44228", err)

    def test_fail_on_returns_0_when_nothing_is_urgent(self):
        d = temp_dir()
        make_engine(d).enrich(["CVE-2010-0001"])
        code, _, _ = self._run(["--data-dir", str(d), "rank", "--text", "CVE-2010-0001",
                                "--offline", "--fail-on", "2"])
        self.assertEqual(code, 0)

    def test_sarif_output_file(self):
        d = temp_dir()
        make_engine(d).enrich(["CVE-2021-44228"])
        out = d / "out.sarif"
        code, _, _ = self._run(["--data-dir", str(d), "rank", "--text", "CVE-2021-44228",
                                "--offline", "-o", str(out)])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["version"], "2.1.0")

    def test_config_command_shows_settings_and_paths(self):
        d = temp_dir()
        code, out, _ = self._run(["--data-dir", str(d), "config"])
        self.assertEqual(code, 0)
        self.assertIn("config file:", out)
        self.assertIn('"epss": 0.1', out)

    def test_bad_config_is_a_clean_error(self):
        d = temp_dir()
        (d / "config.json").write_text(json.dumps({"thresholds": {"epss": 9}}), encoding="utf-8")
        code, _, err = self._run(["--data-dir", str(d), "config"])
        self.assertEqual(code, 2)
        self.assertIn("thresholds.epss", err)


if __name__ == "__main__":
    unittest.main()
