import json
import unittest
from pathlib import Path

from ioc_hunter import defang, extract, refang
from ioc_hunter.exporters import to_csv, to_markdown, to_stix

SAMPLE = (Path(__file__).parent.parent / "samples" / "reporte_apt.txt").read_text(encoding="utf-8")


class TestRefang(unittest.TestCase):
    def test_refang_variants(self):
        self.assertEqual(refang("hxxps://evil[.]com"), "https://evil.com")
        self.assertEqual(refang("1.2.3[.]4"), "1.2.3.4")
        self.assertEqual(refang("a[@]b(.)co"), "a@b.co")

    def test_defang_roundtrip(self):
        for v in ("https://evil.com/x", "evil.com", "8.8.8.8"):
            self.assertEqual(refang(defang(v)), v)


class TestExtract(unittest.TestCase):
    def setUp(self):
        self.r = extract(SAMPLE).iocs

    def test_urls(self):
        self.assertIn("https://dian-pagos.xyz/descarga/factura.zip", self.r["url"])
        self.assertIn("http://185.220.101.45/payload.bin", self.r["url"])

    def test_ips_exclude_private_by_default(self):
        self.assertIn("45.137.21.9", self.r["ipv4"])
        self.assertNotIn("192.168.1.25", self.r["ipv4"])

    def test_include_private(self):
        self.assertIn("192.168.1.25", extract(SAMPLE, include_private=True).iocs["ipv4"])

    def test_domains_and_emails(self):
        self.assertIn("update-checker.online", self.r["domain"])
        self.assertIn("facturacion@dian-pagos.xyz", self.r["email"])
        # el dominio de un email no se duplica como dominio suelto
        self.assertNotIn("banco-seguro.top", self.r["domain"])

    def test_hashes_no_overlap(self):
        self.assertEqual(len(self.r["md5"]), 1)
        self.assertEqual(len(self.r["sha1"]), 1)
        self.assertEqual(len(self.r["sha256"]), 1)

    def test_cve_and_mitre(self):
        self.assertEqual(self.r["cve"], ["CVE-2023-23397", "CVE-2024-21412"])
        self.assertIn("T1566.001", self.r["mitre_technique"])
        self.assertIn("T1105", self.r["mitre_technique"])

    def test_no_false_positive_filenames(self):
        self.assertEqual(extract("abrir config.json y script.py").total(), 0)

    def test_deduplication(self):
        self.assertEqual(extract("evil.com EVIL.com evil[.]com").iocs["domain"], ["evil.com"])


class TestExporters(unittest.TestCase):
    def setUp(self):
        self.result = extract(SAMPLE)

    def test_stix_bundle(self):
        bundle = json.loads(to_stix(self.result))
        self.assertEqual(bundle["type"], "bundle")
        types = {o["type"] for o in bundle["objects"]}
        self.assertTrue({"identity", "indicator", "vulnerability", "attack-pattern"} <= types)

    def test_csv_header(self):
        self.assertTrue(to_csv(self.result).startswith("type,value"))

    def test_markdown_is_defanged(self):
        md = to_markdown(self.result)
        self.assertIn("hxxps://", md)
        self.assertNotIn("https://dian-pagos", md)


if __name__ == "__main__":
    unittest.main()
