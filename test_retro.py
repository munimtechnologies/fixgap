# SPDX-License-Identifier: Apache-2.0
# fixgap retrospective-study tests: MV2, Munim, Inc. -- made with AI agents. Synthetic data only.
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from retro import retro as R  # noqa: E402
from retro import stats as S  # noqa: E402


def rec(gid, published, pkg, summary="", details="", refs=(), cwes=(), aliases=(), eco="PyPI"):
    return {"id": gid, "aliases": list(aliases), "published": published, "summary": summary,
            "details": details, "affected": [{"package": {"ecosystem": eco, "name": pkg}}],
            "references": [{"type": "WEB", "url": u} for u in refs],
            "database_specific": {"cwe_ids": list(cwes), "github_reviewed": True}}


O = rec("GHSA-2345-6789-cfgh", "2023-01-10T00:00:00Z", "Foo", "Path traversal",
        refs=["https://github.com/o/foo/commit/abcdef1234567"], cwes=["CWE-22"],
        aliases=["CVE-2023-0001"])
F = rec("GHSA-jmpq-rvwx-2345", "2024-02-01T00:00:00Z", "foo", "Bypass",
        "This is due to an incomplete fix for CVE-2023-0001.")
G = rec("GHSA-c2c2-f3f3-g4g4", "2024-03-01T00:00:00Z", "bar", "Other",
        "Incomplete fix for CVE-2023-0001 in a different package.")
H = rec("GHSA-h5h5-j6j6-m7m7", "2024-04-01T00:00:00Z", "foo", "Same package",
        "Related to CVE-2023-0001 but says nothing about the fix.")
EARLY = rec("GHSA-p8p8-q9q9-r2r2", "2022-06-01T00:00:00Z", "foo", "Earlier",
            "An incomplete fix for CVE-2023-0001 (impossible order).")


class TestLabels(unittest.TestCase):
    def test_followup_link(self):
        links = R.label_followups([O, F, G, H, EARLY])
        self.assertEqual(sorted(links), ["GHSA-2345-6789-cfgh"])
        self.assertEqual([x["followup"] for x in links["GHSA-2345-6789-cfgh"]],
                         ["GHSA-jmpq-rvwx-2345"])
        self.assertEqual(links["GHSA-2345-6789-cfgh"][0]["via"], "CVE-2023-0001")

    def test_choose_fix_ref_prefers_commit(self):
        r = rec("GHSA-x", "2023-01-01T00:00:00Z", "foo",
                refs=["https://github.com/o/r/pull/12",
                      "https://github.com/o/r.git/commit/ABCDEF1234567#diff-1"])
        ref = R.choose_fix_ref(r)
        self.assertEqual(ref["kind"], "commit")
        self.assertEqual(ref["repo"], "r")
        self.assertEqual(ref["ref"], "abcdef1234567")
        self.assertEqual(ref["diff_url"], "https://github.com/o/r/commit/abcdef1234567.diff")
        r2 = rec("GHSA-y", "2023-01-01T00:00:00Z", "foo", refs=["https://github.com/o/r/pull/12"])
        self.assertEqual(R.choose_fix_ref(r2)["kind"], "pull")
        self.assertIsNone(R.choose_fix_ref(rec("GHSA-z", "2023", "foo")))

    def test_build_sample(self):
        negs = [rec("GHSA-neg%d" % i, "2023-0%d-01T00:00:00Z" % (i + 1), "p%d" % i,
                    refs=["https://github.com/o/p%d/commit/%07d" % (i, i + 1)]) for i in range(5)]
        dup = rec("GHSA-dupe", "2023-05-01T00:00:00Z", "foo",
                  refs=["https://github.com/o/foo/commit/abcdef1234567"])
        other_year = rec("GHSA-y2025", "2025-05-01T00:00:00Z", "q",
                         refs=["https://github.com/o/q/commit/1234567"])
        records = [O, F, dup, other_year] + negs
        links = R.label_followups(records)
        cases = R.build_sample(records, links, "2022-01-01", "2026-06-30", 3, 400)
        pos = [c for c in cases if c["label"] == 1]
        neg = [c for c in cases if c["label"] == 0]
        self.assertEqual([c["id"] for c in pos], ["GHSA-2345-6789-cfgh"])
        self.assertEqual(len(neg), 3)
        self.assertNotIn("GHSA-dupe", [c["id"] for c in neg])
        self.assertNotIn("GHSA-y2025", [c["id"] for c in neg])
        self.assertTrue(all(c["ecosystem"] == "PyPI" and c["year"] == "2023" for c in neg))
        self.assertEqual(pos[0]["cwe_bucket"], "path")
        again = R.build_sample(records, links, "2022-01-01", "2026-06-30", 3, 400)
        self.assertEqual([c["id"] for c in cases], [c["id"] for c in again])

    def test_safe_member_name(self):
        self.assertEqual(R.safe_member_name("repo-abc/app/x.py"), "app/x.py")
        self.assertIsNone(R.safe_member_name("repo-abc/../etc/passwd"))
        self.assertIsNone(R.safe_member_name("top"))
        self.assertEqual(R.safe_member_name("/repo-abc/a.py"), "a.py")

    def test_cwe_bucket(self):
        self.assertEqual(R.cwe_bucket(["CWE-22"]), "path")
        self.assertEqual(R.cwe_bucket(["CWE-918"]), "ssrf_redirect")
        self.assertEqual(R.cwe_bucket([]), "other")

    def test_analyse_small(self):
        cases = []
        for i in range(10):
            cases.append({"id": "p%d" % i, "label": 1, "diff_status": "ok", "diff_score": 1.0 if i < 6 else 0.0,
                          "diff_level": "medium", "diff_rules": ["FG002"] if i < 6 else [],
                          "test_files_changed": 0, "cwe_bucket": "path"})
        for i in range(30):
            cases.append({"id": "n%d" % i, "label": 0, "diff_status": "ok", "diff_score": 1.0 if i < 6 else 0.0,
                          "diff_level": "low", "diff_rules": ["FG002"] if i < 6 else [],
                          "test_files_changed": 1, "cwe_bucket": "path"})
        out = R.analyse(cases)
        self.assertEqual(out["positives_with_diff"], 10)
        self.assertAlmostEqual(out["primary_any_flag"]["rate_ratio"], 3.0)
        self.assertTrue(out["verdict_h1"].startswith("report-only"))
        self.assertAlmostEqual(out["primary_mh_or_by_cwe_bucket"]["or"], (6 * 24) / (4 * 6))


class TestStats(unittest.TestCase):
    def test_wilson(self):
        p, lo, hi = S.wilson(5, 10)
        self.assertAlmostEqual(p, 0.5)
        self.assertAlmostEqual(lo, 0.2366, places=3)
        self.assertAlmostEqual(hi, 0.7634, places=3)
        self.assertEqual(S.wilson(0, 0), (None, None, None))

    def test_mh_single_stratum(self):
        m = S.mantel_haenszel([(10, 5, 5, 10)])
        self.assertAlmostEqual(m["or"], 4.0)
        self.assertLess(m["lo"], 4.0)
        self.assertGreater(m["hi"], 4.0)
        self.assertIsNone(S.mantel_haenszel([(0, 5, 0, 5)])["or"])

    def test_auc_and_rr(self):
        self.assertAlmostEqual(S.auc([2, 3], [1, 2]), 0.875)
        self.assertIsNone(S.auc([], [1]))
        self.assertAlmostEqual(S.rate_ratio(10, 20, 5, 20)[0], 2.0)


if __name__ == "__main__":
    unittest.main()
