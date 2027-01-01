# SPDX-License-Identifier: Apache-2.0
# fixgap second-test (CVE list) tests: MV2, Munim, Inc. -- made with AI agents. Synthetic data only.
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from retro import cve as C  # noqa: E402
from retro import retro as R  # noqa: E402


def cve(cid, pub, text, refs=(), products=(("n/a", "n/a"),), cwes=(), adp_cwes=(),
        state="PUBLISHED", assigner="mitre"):
    return {"cveMetadata": {"cveId": cid, "state": state, "datePublished": pub,
                            "assignerShortName": assigner},
            "containers": {
                "cna": {"descriptions": [{"lang": "en", "value": text}],
                        "affected": [{"vendor": v, "product": p} for v, p in products],
                        "references": [{"url": u} for u in refs],
                        "problemTypes": [{"descriptions": [
                            {"type": "CWE", "lang": "en", "cweId": c, "description": c + " x"}
                            for c in cwes]}]},
                "adp": [{"problemTypes": [{"descriptions": [
                    {"type": "CWE", "lang": "en", "cweId": c, "description": c} for c in adp_cwes]}]}]}}


O = cve("CVE-2021-0001", "2021-03-01T10:00:00.000Z", "Heap overflow in ImageMagick.",
        refs=["https://github.com/ImageMagick/ImageMagick/commit/abcdef1234567"], adp_cwes=["CWE-787"])
F = cve("CVE-2022-0002", "2022-05-01T00:00:00",
        "ImageMagick heap overflow. NOTE: this vulnerability exists because of an incomplete fix "
        "for CVE-2021-0001.", refs=["https://github.com/ImageMagick/ImageMagick/issues/9"])
G = cve("CVE-2022-0003", "2022-06-01T00:00:00",
        "Incomplete fix for CVE-2021-0001 in another product.", refs=["https://github.com/x/y/issues/1"],
        products=(("acme", "foo"),))
NEGS = [cve("CVE-2021-10%02d" % i, "2021-0%d-01T00:00:00" % (i + 2), "Bug.",
            refs=["https://github.com/o/p%d/commit/%07d" % (i, i + 1)]) for i in range(5)]
GH = cve("CVE-2021-2000", "2021-06-01T00:00:00", "x", refs=["https://github.com/o/q/commit/1111111"],
         assigner="GitHub_M")
LATE = cve("CVE-2023-3000", "2023-06-01T00:00:00", "y", refs=["https://github.com/o/z/commit/2222222"])


class TestSlim(unittest.TestCase):
    def test_slim_fields(self):
        s = C.slim(O)
        self.assertEqual(s["id"], "CVE-2021-0001")
        self.assertEqual(s["published"], "2021-03-01T10:00:00Z")
        self.assertEqual(s["details"], "")
        self.assertEqual(R.packages(s), {"github:imagemagick/imagemagick"})
        self.assertEqual(R.primary_ecosystem(s), "CVE")
        self.assertEqual(s["database_specific"]["cwe_ids"], ["CWE-787"])
        self.assertEqual(R.cwe_bucket(s["database_specific"]["cwe_ids"]), "memory")
        self.assertEqual(R.choose_fix_ref(s)["diff_url"],
                         "https://github.com/ImageMagick/ImageMagick/commit/abcdef1234567.diff")
        f = C.slim(F)
        self.assertIn("incomplete fix", f["details"])
        self.assertEqual(f["published"], "2022-05-01T00:00:00Z")

    def test_slim_cna_cwe_wins_and_products(self):
        s = C.slim(cve("CVE-2020-5", "2020-01-01T00:00:00", "t", products=(("Acme", "Widget"),),
                       cwes=["CWE-79"], adp_cwes=["CWE-20"]))
        self.assertEqual(s["database_specific"]["cwe_ids"], ["CWE-79"])
        self.assertEqual(R.packages(s), {"widget"})

    def test_slim_skips(self):
        self.assertIsNone(C.slim(cve("CVE-2021-9", "2021-01-01T00:00:00", "x", state="REJECTED")))
        self.assertIsNone(C.slim(cve("CVE-2021-9", None, "x")))

    def test_ghsa_linked(self):
        s = C.slim(O)
        self.assertFalse(C.ghsa_linked(s, set()))
        self.assertTrue(C.ghsa_linked(s, {"CVE-2021-0001"}))
        self.assertTrue(C.ghsa_linked(C.slim(GH), set()))
        r = C.slim(cve("CVE-2021-7", "2021-01-01T00:00:00", "x",
                       refs=["https://github.com/o/r/security/advisories/GHSA-aaaa-bbbb-cccc"]))
        self.assertTrue(C.ghsa_linked(r, set()))


class TestLabelAndSample(unittest.TestCase):
    def test_end_to_end(self):
        recs = [C.slim(x) for x in [O, F, G, GH, LATE] + NEGS]
        links = R.label_followups(recs)
        self.assertEqual(sorted(links), ["CVE-2021-0001"])
        self.assertEqual([x["followup"] for x in links["CVE-2021-0001"]], ["CVE-2022-0002"])
        eligible = [r for r in recs if not C.ghsa_linked(r, set())]
        cases = R.build_sample(eligible, links, "2018-01-01", "2026-06-30", 3, 400)
        pos = [c for c in cases if c["label"] == 1]
        neg = [c for c in cases if c["label"] == 0]
        self.assertEqual([c["id"] for c in pos], ["CVE-2021-0001"])
        self.assertEqual(pos[0]["cwe_bucket"], "memory")
        self.assertEqual(pos[0]["followups"][0]["followup"], "CVE-2022-0002")
        self.assertEqual(len(neg), 3)
        self.assertTrue(all(c["year"] == "2021" for c in neg))
        self.assertNotIn("CVE-2021-2000", [c["id"] for c in cases])
        self.assertNotIn("CVE-2023-3000", [c["id"] for c in cases])


DIFF = ("diff --git a/src/a.c b/src/a.c\n--- a/src/a.c\n+++ b/src/a.c\n@@ -1,2 +1,3 @@\n int x;\n"
        "+if (n > len) return -1;\n memcpy(d, s, n);\n"
        "diff --git a/t/test_a.py b/t/test_a.py\n--- a/t/test_a.py\n+++ b/t/test_a.py\n"
        "@@ -0,0 +1,2 @@\n+x = 1\n+y = 2\n")


def case(cid, label, score, rules, published="2021-01-01T00:00:00Z", followups=()):
    return {"id": cid, "label": label, "diff_status": "ok", "diff_score": score, "diff_rules": list(rules),
            "diff_level": "low" if score else "none", "test_files_changed": 0, "cwe_bucket": "memory",
            "diff_language": "c", "year": published[:4], "published": published,
            "followups": list(followups)}


class TestHelpers(unittest.TestCase):
    def test_diff_language(self):
        self.assertEqual(C.diff_language(DIFF), "c")
        self.assertEqual(C.diff_language(""), "none")

    def test_lag_and_median(self):
        c = {"published": "2021-03-01T10:00:00Z",
             "followups": [{"followup_published": "2022-05-01T00:00:00Z"},
                           {"followup_published": "2021-04-01T00:00:00Z"}]}
        self.assertEqual(C.first_followup_lag_days(c), 31)
        self.assertIsNone(C.first_followup_lag_days({"published": "2021-01-01", "followups": []}))
        self.assertEqual(C.median([3, 1, 2]), 2.0)
        self.assertEqual(C.median([1, 2, 3, 4]), 2.5)
        self.assertIsNone(C.median([]))

    def test_secondary(self):
        cases = [case("p0", 1, 0.5, ["FG007"], followups=[{"followup_published": "2021-12-31T00:00:00Z"}]),
                 case("p1", 1, 1.0, ["FG002"]), case("p2", 1, 0.0, []), case("p3", 1, 0.0, [])]
        cases += [case("n0", 0, 0.5, ["FG007"]), case("n1", 0, 1.0, ["FG002"])]
        cases += [case("n%d" % i, 0, 0.0, []) for i in range(2, 8)]
        out = C.secondary(cases)
        self.assertAlmostEqual(out["ceiling"]["q_negatives_flagged"], 0.25)
        self.assertAlmostEqual(out["ceiling"]["rate_ratio_ceiling"], 4.0)
        self.assertEqual(out["without_fg007"]["positives"], {"k": 1, "n": 4})
        self.assertEqual(out["without_fg007"]["negatives"], {"k": 1, "n": 8})
        self.assertAlmostEqual(out["without_fg007"]["rate_ratio"], 2.0)
        self.assertAlmostEqual(out["mh_or_by_diff_language"]["or"], 3.0)
        self.assertEqual(out["strata_diff_language"]["c"],
                         {"pos_flag": 2, "pos_noflag": 2, "neg_flag": 2, "neg_noflag": 6})
        self.assertEqual(out["published_2022_or_later"]["positives_with_diff"], 0)
        self.assertEqual(out["followup_lag_days"]["n"], 1)
        self.assertEqual(out["followup_lag_days"]["median"], 364.0)
        self.assertEqual(out["followup_lag_days"]["share_within_365"], 1.0)


class TestArchive(unittest.TestCase):
    def test_nested_zip(self):
        d = tempfile.mkdtemp(prefix="fixgap-cve-")
        self.addCleanup(shutil.rmtree, d, True)
        inner = os.path.join(d, "inner-src.zip")
        with zipfile.ZipFile(inner, "w") as z:
            z.writestr("cves/2021/0xxx/CVE-2021-0001.json", json.dumps(O))
            z.writestr("cves/deltaLog.json", "[]")
            z.writestr("cves/2021/0xxx/CVE-2021-0002.json", "{not json")
        outer = os.path.join(d, "all.zip.zip")
        with zipfile.ZipFile(outer, "w") as z:
            z.write(inner, "cves.zip")
        scratch = os.path.join(d, "scratch")
        os.makedirs(scratch)
        got = list(C.iter_cve_json(outer, scratch))
        self.assertEqual([g["cveMetadata"]["cveId"] for g in got], ["CVE-2021-0001"])


if __name__ == "__main__":
    unittest.main()
