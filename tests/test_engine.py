import io
import json
import unittest

from epss_desk.core import reports
from epss_desk.core.cache import Cache
from epss_desk.core.engine import Engine
from epss_desk.core.models import PRIORITY_LABELS
from epss_desk.mcp import handle, serve
from tests.support import FakeHttp, SCORE_DATE, make_engine, temp_dir

LOG4J = "CVE-2021-44228"
CNA_ONLY = "CVE-2023-4863"
NOTHING = "CVE-2024-0001"
LOW = "CVE-2010-0001"


class EngineEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = temp_dir()
        cls.http = FakeHttp()
        cls.engine = make_engine(cls.dir, cls.http)
        cls.cves = [LOG4J, CNA_ONLY, NOTHING, LOW]
        cls.result = cls.engine.enrich(cls.cves, seen_in={LOG4J: ["report.txt line 3"]})

    def by_cve(self, cve):
        return next(r for r in self.result.records if r.cve == cve)

    def test_log4shell_is_priority_one_with_nvd_score(self):
        rec = self.by_cve(LOG4J)
        self.assertEqual(rec.priority, 1)
        self.assertEqual(rec.label, PRIORITY_LABELS[1])
        self.assertTrue(rec.kev)
        self.assertEqual(rec.cvss, 10.0)
        self.assertEqual(rec.cvss_source, "NVD")
        self.assertEqual(rec.seen_in, ["report.txt line 3"])
        self.assertIn("CISA KEV", rec.reason)

    def test_cvss_falls_back_to_the_issuing_cna_and_says_so(self):
        rec = self.by_cve(CNA_ONLY)
        self.assertEqual(rec.cvss, 8.8)
        self.assertEqual(rec.cvss_source, "CNA:chrome")
        # NVD supplied the text, so it is kept; only the score came from the CNA.
        self.assertEqual(rec.description, "Heap buffer overflow in libwebp.")
        self.assertEqual(rec.priority, 4)  # EPSS 0.091 is below 0.1, CVSS 8.8 is high

    def test_missing_everything_is_not_treated_as_zero(self):
        rec = self.by_cve(NOTHING)
        self.assertEqual(rec.cvss, None)
        self.assertEqual(rec.priority, 4)
        self.assertTrue(rec.provisional)
        self.assertIn("CVSS unknown", rec.reason)

    def test_low_risk_is_normal_cycle(self):
        rec = self.by_cve(LOW)
        self.assertEqual(rec.priority, 5)
        self.assertEqual(rec.cvss_source, "NVD")

    def test_offline_gives_identical_answers_from_cache(self):
        offline = Engine(Cache(self.dir / "cache.sqlite"), http=FakeHttp(offline=True))
        again = offline.enrich(self.cves, seen_in={LOG4J: ["report.txt line 3"]}, offline=True)
        self.assertEqual([r.to_dict() for r in again.records], [r.to_dict() for r in self.result.records])

    def test_unreachable_network_still_works_from_cache(self):
        dead = Engine(Cache(self.dir / "cache.sqlite"), http=FakeHttp(offline=True))
        res = dead.enrich([LOG4J], refresh=True)  # refresh forces the network attempts that fail
        self.assertEqual(res.records[0].priority, 1)
        self.assertTrue(any("unavailable" in w for w in res.warnings))

    def test_invalid_entries_are_skipped_and_reported(self):
        res = self.engine.enrich(["not-a-cve", LOW], offline=True)
        self.assertEqual([r.cve for r in res.records], [LOW])
        self.assertTrue(any("skipped" in w for w in res.warnings))


class MixedReportOf500(unittest.TestCase):
    def test_500_cves_import_and_rank_without_crashing(self):
        from epss_desk.core.sources import RateLimiter
        dir_ = temp_dir()
        engine = make_engine(dir_)
        engine.nvd_limiter = RateLimiter(0)  # no real waiting against the fake network
        synthetic = [f"CVE-2020-{100000 + i}" for i in range(495)]
        cves = [LOG4J, CNA_ONLY, LOW, NOTHING, "CVE-2019-0708"] + synthetic
        engine.enrich(cves)  # warm the cache
        res = engine.enrich(cves, offline=True)
        self.assertEqual(len(res.records), 500)
        log4j = next(r for r in res.records if r.cve == LOG4J)
        self.assertEqual(log4j.priority, 1)
        unknown = [r for r in res.records if r.cvss is None and r.epss is None]
        self.assertTrue(unknown and all(r.provisional for r in unknown))


class ReplayAndChanges(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = temp_dir()
        cls.engine = make_engine(cls.dir)
        cls.engine.enrich([LOG4J, LOW])  # warm the cache

    def test_replay_shows_the_day_before_kev(self):
        before = self.engine.enrich([LOG4J], as_of="2021-12-09").records[0]
        self.assertFalse(before.kev)
        self.assertEqual(before.epss, 0.52)
        self.assertEqual(before.priority, 2)  # EPSS 0.52 and CVSS 10 (current CVSS, stated in the notes)

    def test_replay_falls_back_to_the_daily_archive(self):
        from tests.support import ARCHIVE_DATE
        rec = self.engine.enrich([LOG4J], as_of=ARCHIVE_DATE).records[0]
        self.assertEqual(rec.epss, 0.3)
        self.assertEqual(rec.epss_date, ARCHIVE_DATE)

    def test_replay_with_no_data_says_so(self):
        res = self.engine.enrich([LOG4J], as_of="2019-03-03")
        self.assertIsNone(res.records[0].epss)
        self.assertTrue(any("no EPSS score for 2019-03-03" in w for w in res.records[0].warnings))

    def test_changes_explain_kev_and_epss_movement(self):
        changes, _ = self.engine.replay_changes([LOG4J], "2021-12-09", SCORE_DATE)
        change = next(c for c in changes if c.cve == LOG4J)
        self.assertEqual((change.before, change.after, change.direction), (2, 1, "up"))
        self.assertIn("added to KEV", change.reasons)
        self.assertTrue(any(r.startswith("EPSS rose from 0.520 to 0.970") for r in change.reasons))

    def test_scan_comparison_reports_new_and_removed(self):
        a = self.engine.enrich([LOW]).records
        b = self.engine.enrich([LOG4J]).records
        changes = Engine.explain_changes(a, b)
        kinds = {c.cve: c.direction for c in changes}
        self.assertEqual(kinds, {LOW: "removed", LOG4J: "new"})

    def test_distribution_marks_the_cve(self):
        data = self.engine.distribution(LOG4J)
        self.assertTrue(data["available"])
        self.assertEqual(data["total"], 5)
        self.assertEqual(sum(data["counts"]), 5)
        self.assertGreater(data["marker"]["percentile_in_file"], 0.5)


class DecisionLog(unittest.TestCase):
    def test_accepted_risk_is_flagged_when_evidence_changes(self):
        dir_ = temp_dir()
        engine = make_engine(dir_)
        engine.enrich([CNA_ONLY])
        engine.decide(CNA_ONLY, "accept", note="internal only")
        self.assertFalse(engine.review_decisions()[0]["flagged"])

        # Simulate EPSS rising from 0.091 to 0.5 since the decision.
        engine.cache.store_epss([(CNA_ONLY, SCORE_DATE, 0.5, 0.9)])
        item = engine.review_decisions(offline=True)[0]
        self.assertTrue(item["flagged"])
        self.assertTrue(any("EPSS rose" in f for f in item["flags"]))

    def test_postponed_past_review_date_is_flagged(self):
        dir_ = temp_dir()
        engine = make_engine(dir_)
        engine.decide(LOW, "postpone", until="2020-01-01", offline=False)
        item = engine.review_decisions(offline=True)[0]
        self.assertIn("postponed until 2020-01-01, which has passed", item["flags"])

    def test_invalid_status_is_rejected(self):
        engine = make_engine(temp_dir())
        with self.assertRaises(ValueError):
            engine.decide(LOW, "ignore")


class Mcp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = make_engine(temp_dir())
        cls.engine.enrich([LOG4J, LOW])

    def call(self, name, args):
        reply = handle(self.engine, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                     "params": {"name": name, "arguments": args}})
        return reply["result"]

    def test_lists_only_read_only_tools(self):
        names = {t["name"] for t in handle(self.engine, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
        self.assertEqual(names, {"lookup_cve", "rank_cves", "cve_history", "epss_distribution", "recent_kev"})

    def test_rank_returns_sorted_json(self):
        result = self.call("rank_cves", {"cves": [LOW, LOG4J], "offline": True})
        data = json.loads(result["content"][0]["text"])
        self.assertEqual([r["cve"] for r in data["results"]], [LOG4J, LOW])
        self.assertFalse(result["isError"])

    def test_bad_input_is_an_error_not_a_crash(self):
        result = self.call("lookup_cve", {"cves": ["hello"]})
        self.assertTrue(result["isError"])

    def test_unknown_method_and_garbage_lines(self):
        out = io.StringIO()
        serve(self.engine, stdin=io.StringIO("not json\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"nope\"}\n"), stdout=out)
        lines = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["error"]["code"], -32601)


class Reports(unittest.TestCase):
    def test_html_escapes_imported_text(self):
        engine = make_engine(temp_dir())
        recs = engine.enrich([LOW], seen_in={LOW: ["<img src=x onerror=alert(1)>"]}, offline=True).records
        page = reports.to_html(recs)
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;img src=x", page)
        self.assertIn("Content-Security-Policy", page)

    def test_csv_has_header_and_one_row_per_cve(self):
        engine = make_engine(temp_dir())
        recs = engine.enrich([LOG4J, LOW], offline=True).records
        lines = reports.to_csv(recs).strip().splitlines()
        self.assertTrue(lines[0].startswith("priority,label,cve"))
        self.assertEqual(len(lines), 3)


if __name__ == "__main__":
    unittest.main()
