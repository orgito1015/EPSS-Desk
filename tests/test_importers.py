import json
import unittest

from epss_desk.core.importers import ImportFailed, import_bytes, import_text

NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
<host><address addr="10.0.0.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><service name="https"/>
<script id="vulners" output="cpe:/a:apache:http_server:2.4.49
CVE-2021-41773 7.5 https://vulners.com/cve/CVE-2021-41773">
<table><elem key="id">CVE-2021-41773</elem></table>
</script></port></ports></host>
</nmaprun>"""

NUCLEI = "\n".join([
    json.dumps({"template-id": "log4j-rce", "matched-at": "https://app.example/login",
                "info": {"severity": "critical", "classification": {"cve-id": ["CVE-2021-44228"]}}}),
    json.dumps({"template-id": "misc", "matched-at": "http://10.0.0.9", "info": {"severity": "info"}}),
])

CDX_COMPONENTS_ONLY = json.dumps({
    "bomFormat": "CycloneDX", "specVersion": "1.5",
    "components": [{"type": "library", "name": "log4j-core", "version": "2.14.1"}],
})

CDX_WITH_VULNS = json.dumps({
    "bomFormat": "CycloneDX", "specVersion": "1.5",
    "components": [{"type": "library", "name": "log4j-core", "version": "2.14.1", "bom-ref": "pkg:maven/log4j"}],
    "vulnerabilities": [{"id": "CVE-2021-44228", "affects": [{"ref": "pkg:maven/log4j"}]}],
})


class Importers(unittest.TestCase):
    def test_plain_text_finds_every_cve(self):
        res = import_text("Scanner found CVE-2021-44228 and cve-2019-0708.\nsame CVE-2021-44228 again")
        self.assertEqual(list(res.cves), ["CVE-2021-44228", "CVE-2019-0708"])
        self.assertEqual(res.format, "text")

    def test_csv_records_row_and_column(self):
        raw = b"host,finding,cve\n10.0.0.2,old lib,CVE-2019-0708\n10.0.0.3,ok,\n"
        res = import_bytes(raw, "scan.csv")
        self.assertEqual(list(res.cves), ["CVE-2019-0708"])
        self.assertIn("row 2 cve", res.cves["CVE-2019-0708"][0])

    def test_json_walks_strings(self):
        raw = json.dumps({"findings": [{"id": "CVE-2021-44228"}, {"note": "none"}]}).encode()
        res = import_bytes(raw, "report.json")
        self.assertEqual(list(res.cves), ["CVE-2021-44228"])

    def test_nmap_xml_keeps_host_and_port(self):
        res = import_bytes(NMAP_XML.encode(), "nmap.xml")
        self.assertEqual(res.format, "nmap-xml")
        self.assertEqual(list(res.cves), ["CVE-2021-41773"])
        self.assertIn("10.0.0.5:443", res.cves["CVE-2021-41773"][0])

    def test_xml_with_doctype_is_refused(self):
        evil = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "CVE-2021-44228">]><r>&a;</r>'
        with self.assertRaises(ImportFailed):
            import_bytes(evil.encode(), "x.xml")

    def test_nuclei_jsonl(self):
        res = import_bytes(NUCLEI.encode(), "nuclei.jsonl")
        self.assertEqual(res.format, "nuclei-jsonl")
        self.assertEqual(list(res.cves), ["CVE-2021-44228"])

    def test_sbom_with_components_only_warns(self):
        res = import_bytes(CDX_COMPONENTS_ONLY.encode(), "sbom.cdx.json")
        self.assertEqual(res.cves, {})
        self.assertTrue(any("no vulnerabilities" in w for w in res.warnings))

    def test_sbom_with_vulnerabilities(self):
        res = import_bytes(CDX_WITH_VULNS.encode(), "sbom.cdx.json")
        self.assertEqual(list(res.cves), ["CVE-2021-44228"])

    def test_oversized_input_is_refused(self):
        with self.assertRaises(ImportFailed):
            import_bytes(b"x" * (25 * 1024 * 1024 + 1), "big.txt")


if __name__ == "__main__":
    unittest.main()
