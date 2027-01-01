# SPDX-License-Identifier: Apache-2.0
# fixgap tests: MV2, Munim, Inc. -- made with AI agents. Synthetic fixtures only.
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fixgap import diff as D  # noqa: E402
from fixgap import cli  # noqa: E402
from fixgap.rules import check_diff, payload_literals, guard_names  # noqa: E402


def mk(path, lines, header="@@ -10,4 +10,6 @@"):
    return "\n".join(["diff --git a/%s b/%s" % (path, path), "index 1111111..2222222 100644",
                      "--- a/%s" % path, "+++ b/%s" % path, header] + lines) + "\n"


PREFIX_DIFF = mk("app/files.py", [
    '     base = "/srv/data"',
    "-    path = os.path.join(base, name)",
    "+    path = os.path.join(base, name)",
    "+    if not path.startswith(base):",
    '+        raise ValueError("bad path")',
    "     return open(path).read()",
])

JS_DIFF = mk("lib/sanitize.js", [
    " function clean(p) {",
    "+  const BLOCKED = ['../', '..\\\\', '%2e%2e'];",
    "+  p = p.replace('../', '');",
    "   return p;",
    " }",
], header="@@ -1,3 +1,5 @@")

PY_DIFF = mk("svc/fetch.py", [
    '+    if not re.match(r"[a-z0-9_-]+", name):',
    '+        raise ValueError("invalid name")',
    '+    if host == "127.0.0.1" or host == "localhost":',
    '+        raise ValueError("internal")',
    "     return requests.get(url)",
], header="@@ -5,2 +5,6 @@ def fetch(url, name):")

DECODE_DIFF = mk("web/paths.py", [
    "+def decode_path(p, strict=False):",
    "+    # TODO: this does not cover double encoding yet",
    "+    for _ in range(3):",
    "+        p = unquote(p)",
    "+    return p",
], header="@@ -1,3 +1,8 @@")

TEST_ONLY_DIFF = mk("tests/test_files.py", [
    "+    if path.startswith(base):",
    "+        pass",
], header="@@ -1,1 +1,3 @@")

DOC_DIFF = mk("CHANGELOG.md", [
    "+- Partially mitigates the traversal issue in downloads.",
], header="@@ -1,1 +1,2 @@")

SIBLING_DIFF = mk("app/handlers.py", [
    " def read_a(name):",
    "-    path = os.path.join(BASE, name)",
    "+    path = safe_join(BASE, name)",
    "     return open(path).read()",
], header="@@ -3,3 +3,3 @@ import os")


class TestDiffParser(unittest.TestCase):
    def test_parse_lines_and_numbers(self):
        files = D.parse(PREFIX_DIFF)
        self.assertEqual(len(files), 1)
        f = files[0]
        self.assertEqual(f.path, "app/files.py")
        self.assertEqual(f.language, "python")
        self.assertTrue(f.is_source)
        self.assertEqual([n for n, _ in f.added()], [11, 12, 13])
        self.assertEqual(f.n_added(), 3)
        self.assertEqual(f.n_removed(), 1)

    def test_two_files_and_test_paths(self):
        files = D.parse(PREFIX_DIFF + TEST_ONLY_DIFF)
        self.assertEqual([f.path for f in files], ["app/files.py", "tests/test_files.py"])
        self.assertFalse(files[0].is_test)
        self.assertTrue(files[1].is_test)
        self.assertTrue(D.is_test_path("src/foo.spec.ts"))
        self.assertTrue(D.is_test_path("pkg/foo_test.go"))
        self.assertFalse(D.is_test_path("src/contest.py"))

    def test_new_file(self):
        text = "\n".join(["diff --git a/x.go b/x.go", "new file mode 100644", "--- /dev/null",
                          "+++ b/x.go", "@@ -0,0 +1,2 @@", "+package x", "+var A = 1"]) + "\n"
        f = D.parse(text)[0]
        self.assertEqual(f.path, "x.go")
        self.assertEqual([n for n, _ in f.added()], [1, 2])


class TestRules(unittest.TestCase):
    def test_prefix(self):
        r = check_diff(PREFIX_DIFF)
        self.assertEqual(r["rules_fired"], ["FG001"])
        self.assertEqual(r["level"], "medium")
        self.assertEqual(r["findings"][0]["line"], 12)
        self.assertEqual(r["test_files_changed"], 0)

    def test_denylist_and_strip(self):
        r = check_diff(JS_DIFF)
        self.assertIn("FG002", r["rules_fired"])
        self.assertIn("FG003", r["rules_fired"])
        self.assertEqual(r["level"], "high")
        strip = [f for f in r["findings"] if f["rule"] == "FG003"][0]
        self.assertIn("only the first match", strip["message"])

    def test_regex_and_address(self):
        r = check_diff(PY_DIFF)
        self.assertIn("FG004", r["rules_fired"])
        self.assertIn("FG005", r["rules_fired"])

    def test_off_default_partial_bounded_decode(self):
        r = check_diff(DECODE_DIFF)
        for rule in ("FG008", "FG009", "FG010"):
            self.assertIn(rule, r["rules_fired"])
        dec = [f for f in r["findings"] if f["rule"] == "FG010"][0]
        self.assertEqual(dec["line"], 3)

    def test_tests_ignored(self):
        r = check_diff(TEST_ONLY_DIFF)
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["level"], "none")
        self.assertEqual(r["test_files_changed"], 1)

    def test_doc_partial(self):
        r = check_diff(DOC_DIFF)
        self.assertEqual(r["rules_fired"], ["FG009"])

    def test_no_false_alarm_on_plain_code(self):
        text = mk("app/util.py", [
            '+    print("Loading...")',
            '+    parts = "a;b".split(";")',
            '+    return "\\n".join(parts)',
        ], header="@@ -1,1 +1,4 @@")
        r = check_diff(text)
        self.assertEqual(r["rules_fired"], [])

    def test_payload_literals(self):
        self.assertEqual(payload_literals("x = ['../', 'ok', 'javascript:alert(1)']"),
                         ["../", "javascript:alert(1)"])
        self.assertEqual(payload_literals('print("Loading...")'), [])

    def test_guard_names(self):
        g = guard_names(["if not is_safe_path(p) and validate(x) and isinstance(p, str):",
                         "issue(x); hash(y); checkout(z)"])
        self.assertIn("is_safe_path", g)
        self.assertIn("validate", g)
        self.assertNotIn("isinstance", g)
        self.assertNotIn("issue", g)
        self.assertNotIn("hash", g)


class TestSiblings(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.tmp, "app"))
        lines = ["import os", "", "def read_a(name):", "    path = safe_join(BASE, name)",
                 "    return open(path).read()"]
        lines += ["# filler"] * 20
        lines += ["def read_b(name):", "    path = os.path.join(BASE, name)",
                  "    return open(path).read()"]
        with open(os.path.join(self.tmp, "app", "handlers.py"), "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_sibling_found(self):
        r = check_diff(SIBLING_DIFF, repo_dir=self.tmp)
        self.assertIn("FG100", r["rules_fired"])
        self.assertIn("FG007", r["rules_fired"])
        self.assertEqual(r["siblings_total"], 1)
        s = r["siblings"][0]
        self.assertEqual((s["path"], s["line"], s["same_file"]), ("app/handlers.py", 28, True))
        self.assertEqual(r["level"], "high")

    def test_no_repo_no_fg100(self):
        r = check_diff(SIBLING_DIFF)
        self.assertNotIn("FG100", r["rules_fired"])
        self.assertFalse(r["repo_mode"])


class TestCli(unittest.TestCase):
    def run_cli(self, args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main(args)
        return code, buf.getvalue()

    def test_formats_and_exit(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "fix.diff")
            with open(p, "w", encoding="utf-8") as f:
                f.write(PREFIX_DIFF)
            code, out = self.run_cli(["check", p, "--format", "json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["rules_fired"], ["FG001"])
            code, out = self.run_cli(["check", p, "--format", "sarif", "--fail-on", "medium"])
            self.assertEqual(code, 1)
            sarif = json.loads(out)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "FG001")
            code, out = self.run_cli(["check", p, "--format", "md", "--fail-on", "high"])
            self.assertEqual(code, 0)
            self.assertIn("FG001", out)
            self.assertIn("No test file changed", out)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
