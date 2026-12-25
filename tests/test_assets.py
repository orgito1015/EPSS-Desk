import unittest
from pathlib import Path

from epss_desk.core.assets import AssetError, load_assets, match_assets, parse_assets
from epss_desk.core.engine import open_engine
from tests.support import FakeHttp, make_engine, temp_dir

LOG4J = "CVE-2021-44228"

GOOD = """name,internet_facing,owner
DB01,yes,Data team
10.0.0.5,no,
web-frontend,Yes,Web team
"""


class ParseAssets(unittest.TestCase):
    def test_reads_names_exposure_and_owner(self):
        assets = parse_assets(GOOD)
        self.assertEqual(set(assets), {"db01", "10.0.0.5", "web-frontend"})
        self.assertIs(assets["db01"].internet_facing, True)
        self.assertIs(assets["10.0.0.5"].internet_facing, False)
        self.assertEqual(assets["10.0.0.5"].owner, "")
        self.assertEqual(assets["db01"].owner, "Data team")

    def test_blank_exposure_means_unknown_and_header_is_case_insensitive(self):
        assets = parse_assets("Name,Owner\nhost1,Ops\n")
        self.assertIsNone(assets["host1"].internet_facing)
        self.assertEqual(assets["host1"].describe(), "asset host1 (owner Ops)")

    def test_blank_rows_are_skipped(self):
        assets = parse_assets("name\nhost1\n\n,\nhost2\n")
        self.assertEqual(set(assets), {"host1", "host2"})

    def test_missing_name_column_is_an_error(self):
        with self.assertRaisesRegex(AssetError, "'name' column"):
            parse_assets("host,owner\nx,y\n")

    def test_bad_exposure_value_names_the_line(self):
        with self.assertRaisesRegex(AssetError, "line 3: internet_facing must be yes or no, got 'maybe'"):
            parse_assets("name,internet_facing\nhost1,yes\nhost2,maybe\n")

    def test_duplicate_name_is_an_error(self):
        with self.assertRaisesRegex(AssetError, "duplicate asset 'DB01'"):
            parse_assets("name\ndb01\nDB01\n")

    def test_missing_file_is_an_asset_error_not_a_crash(self):
        with self.assertRaises(AssetError):
            load_assets(Path(temp_dir()) / "nope.csv")

    def test_non_text_file_is_an_asset_error(self):
        path = Path(temp_dir()) / "assets.csv"
        path.write_bytes(b"\xff\xfe\x00bad")
        with self.assertRaises(AssetError):
            load_assets(path)


class MatchAssets(unittest.TestCase):
    def setUp(self):
        self.assets = parse_assets(GOOD)

    def test_matches_nessus_style_host_and_port(self):
        found = match_assets(["DB01:443 Apache Log4j RCE"], self.assets)
        self.assertEqual([a.name for a in found], ["DB01"])

    def test_matches_url_host_in_nuclei_style_target(self):
        found = match_assets(["cve-tmpl at https://web-frontend.example.com/login"], self.assets)
        self.assertEqual(found, [])  # the full host name must equal the asset name
        found = match_assets(["cve-tmpl at https://web-frontend/login"], self.assets)
        self.assertEqual([a.name for a in found], ["web-frontend"])

    def test_matches_ip_in_nmap_style_location(self):
        found = match_assets(["10.0.0.5:22 (ssh)"], self.assets)
        self.assertEqual([a.name for a in found], ["10.0.0.5"])

    def test_partial_names_do_not_match(self):
        self.assertEqual(match_assets(["db011:443 thing"], self.assets), [])
        self.assertEqual(match_assets(["db0 thing"], self.assets), [])

    def test_no_assets_or_no_locations_gives_nothing(self):
        self.assertEqual(match_assets(["DB01:443"], {}), [])
        self.assertEqual(match_assets([], self.assets), [])

    def test_each_asset_is_listed_once(self):
        found = match_assets(["db01:443", "DB01:80", "db01 line 9"], self.assets)
        self.assertEqual([a.name for a in found], ["DB01"])


class AssetsInTheEngine(unittest.TestCase):
    def setUp(self):
        self.dir = temp_dir()
        self.engine = make_engine(self.dir, FakeHttp())
        self.where = {LOG4J: ["DB01:443 Apache Log4j RCE"]}

    def record(self, result):
        return next(r for r in result.records if r.cve == LOG4J)

    def test_asset_note_is_added_and_priority_is_unchanged(self):
        before = self.record(self.engine.enrich([LOG4J], seen_in=self.where))
        path = Path(self.dir) / "assets.csv"
        path.write_text(GOOD, encoding="utf-8")
        self.assertEqual(self.engine.use_assets(path), 3)
        after = self.record(self.engine.enrich([LOG4J], seen_in=self.where))

        self.assertEqual(after.priority, before.priority)
        self.assertEqual(after.label, before.label)
        self.assertEqual(after.provisional, before.provisional)
        self.assertEqual(after.assets, ["DB01"])
        self.assertIn("asset DB01 (internet-facing, owner Data team)", after.reason)
        self.assertNotIn("asset", before.reason)

    def test_bad_file_is_refused_and_previous_list_is_kept(self):
        path = Path(self.dir) / "assets.csv"
        path.write_text(GOOD, encoding="utf-8")
        self.engine.use_assets(path)
        path.write_text("host\nx\n", encoding="utf-8")
        with self.assertRaises(AssetError):
            self.engine.use_assets(path)
        self.assertIn("db01", self.engine.assets)

    def test_default_file_in_data_folder_is_loaded_by_open_engine(self):
        folder = Path(self.dir) / "data"
        folder.mkdir()
        (folder / "assets.csv").write_text(GOOD, encoding="utf-8")
        engine = open_engine(folder, http=FakeHttp(offline=True))
        self.assertEqual(set(engine.assets), {"db01", "10.0.0.5", "web-frontend"})

    def test_broken_default_file_is_a_warning_not_a_crash(self):
        folder = Path(self.dir) / "broken"
        folder.mkdir()
        (folder / "assets.csv").write_text("host\nx\n", encoding="utf-8")
        engine = open_engine(folder, http=FakeHttp(offline=True))
        self.assertEqual(engine.assets, {})
        result = engine.enrich([LOG4J], offline=True)
        self.assertTrue(any("assets.csv not applied" in w for w in result.warnings))


if __name__ == "__main__":
    unittest.main()
