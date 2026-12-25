import unittest

from epss_desk.core.models import CveRecord, find_cves, normalize_cve
from epss_desk.core.priority import Thresholds, assign


def rec(epss=None, cvss=None, kev=False) -> CveRecord:
    r = CveRecord(cve="CVE-2000-0001", epss=epss, cvss=cvss, kev=kev, kev_date_added="2021-12-10" if kev else None)
    return assign(r)


class PriorityRules(unittest.TestCase):
    def test_kev_is_fix_now_whatever_the_scores(self):
        r = rec(epss=0.0, cvss=1.0, kev=True)
        self.assertEqual(r.priority, 1)
        self.assertFalse(r.provisional)
        self.assertIn("CISA KEV", r.reason)

    def test_high_epss_and_high_cvss_is_fix_soon(self):
        self.assertEqual(rec(epss=0.5, cvss=7.0).priority, 2)

    def test_high_epss_only_is_review_exposure(self):
        self.assertEqual(rec(epss=0.5, cvss=6.9).priority, 3)

    def test_high_cvss_only_is_schedule(self):
        self.assertEqual(rec(epss=0.05, cvss=9.0).priority, 4)

    def test_neither_is_normal_cycle(self):
        r = rec(epss=0.01, cvss=3.1)
        self.assertEqual(r.priority, 5)
        self.assertFalse(r.provisional)

    def test_epss_threshold_is_inclusive(self):
        self.assertEqual(rec(epss=0.1, cvss=8.0).priority, 2)

    def test_unknown_cvss_is_never_treated_as_zero(self):
        # EPSS is high and CVSS is unknown: the CVE could be priority 2, so show 2 and mark it provisional.
        r = rec(epss=0.5, cvss=None)
        self.assertEqual(r.priority, 2)
        self.assertTrue(r.provisional)
        self.assertIn("CVSS unknown", r.reason)

    def test_unknown_everything_shows_the_most_urgent_possibility(self):
        # Nothing is known, so the CVE could be as urgent as priority 2. It is shown as provisional, not as 5.
        r = rec(epss=None, cvss=None)
        self.assertEqual(r.priority, 2)
        self.assertTrue(r.provisional)

    def test_unknown_epss_with_high_cvss_is_provisional(self):
        r = rec(epss=None, cvss=9.8)
        self.assertEqual(r.priority, 2)
        self.assertTrue(r.provisional)

    def test_custom_thresholds(self):
        r = CveRecord(cve="CVE-2000-0001", epss=0.05, cvss=5.0)
        assign(r, Thresholds(epss=0.04, cvss=5.0))
        self.assertEqual(r.priority, 2)


class CveIds(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_cve(" cve-2021-44228 "), "CVE-2021-44228")
        self.assertIsNone(normalize_cve("CVE-2021"))
        self.assertIsNone(normalize_cve("CVE-2021-44228 extra"))
        self.assertIsNone(normalize_cve(None))

    def test_find_keeps_order_and_drops_duplicates(self):
        text = "see cve-2021-44228, then CVE-2019-0708 and CVE-2021-44228 again"
        self.assertEqual(find_cves(text), ["CVE-2021-44228", "CVE-2019-0708"])


if __name__ == "__main__":
    unittest.main()
