# SPDX-License-Identifier: Apache-2.0
# fixgap: MV2, Munim, Inc. -- made with AI agents.
"""Command line: fixgap check <diff file | -> [--repo DIR] [--format json|md|sarif]
[--fail-on high|medium|low|never]. Exit code 1 when the level reaches --fail-on."""
import argparse
import json
import sys

from . import __version__
from .rules import check_diff

LEVELS = {"none": 0, "low": 1, "medium": 2, "high": 3}
TOOL_URI = "https://github.com/munimtechnologies/fixgap"


def to_markdown(report):
    out = ["## fixgap: is this security fix complete?", "",
           "Level **%s** (score %.2f). Each item is a question for the reviewer, not a verdict."
           % (report["level"], report["score"]), ""]
    if not report["findings"]:
        out.append("No known incomplete-fix shapes found in the added lines.")
    for f in report["findings"]:
        loc = "%s:%s" % (f["path"], f["line"]) if f.get("line") else f["path"]
        out.append("- **%s %s** at `%s`: %s" % (f["rule"], f["title"], loc, f["message"]))
        if f.get("evidence"):
            out.append("  `%s`" % f["evidence"].replace("`", "'"))
    if report.get("siblings"):
        out += ["", "Call sites of the patched sink without the new check:"]
        for s in report["siblings"][:10]:
            out.append("- `%s:%d` %s" % (s["path"], s["line"], s["evidence"].replace("`", "'")))
    if report["test_files_changed"] == 0:
        out += ["", "No test file changed. A regression test that tries variants of the "
                    "original input is the cheapest guard against a second advisory."]
    out += ["", "fixgap %s, Apache-2.0, %s" % (__version__, TOOL_URI)]
    return "\n".join(out) + "\n"


def to_sarif(report):
    rules, results = {}, []
    for f in report["findings"]:
        rules.setdefault(f["rule"], {"id": f["rule"], "name": f["title"],
                                     "shortDescription": {"text": f["title"]},
                                     "helpUri": TOOL_URI})
        loc = {"physicalLocation": {"artifactLocation": {"uri": f["path"]}}}
        if f.get("line"):
            loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
        results.append({"ruleId": f["rule"],
                        "level": "warning" if f["weight"] >= 0.8 else "note",
                        "message": {"text": f["message"]}, "locations": [loc]})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "fixgap", "version": __version__,
                                          "informationUri": TOOL_URI,
                                          "rules": list(rules.values())}},
                      "results": results}]}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="fixgap")
    sub = ap.add_subparsers(dest="cmd")
    c = sub.add_parser("check", help="check a unified diff of a security fix")
    c.add_argument("diff", help="diff file, or - for stdin")
    c.add_argument("--repo", help="checked-out post-fix tree, enables the sibling-sink scan")
    c.add_argument("--format", choices=("json", "md", "sarif"), default="md")
    c.add_argument("--fail-on", choices=("high", "medium", "low", "never"), default="never")
    ap.add_argument("--version", action="version", version="fixgap " + __version__)
    a = ap.parse_args(argv)
    if a.cmd != "check":
        ap.print_help()
        return 2
    if a.diff == "-":
        text = sys.stdin.read()
    else:
        with open(a.diff, encoding="utf-8", errors="replace") as f:
            text = f.read()
    report = check_diff(text, repo_dir=a.repo)
    if a.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    elif a.format == "sarif":
        print(json.dumps(to_sarif(report), indent=2))
    else:
        sys.stdout.write(to_markdown(report))
    if a.fail_on != "never" and LEVELS[report["level"]] >= LEVELS[a.fail_on]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
