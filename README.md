# fixgap

**Is this security fix complete?** fixgap reads the diff of a security fix, before it is
merged or released, and points at the shapes that most often lead to a second advisory:
a denylist, a prefix check, a token stripped instead of rejected, an unanchored validation
regex, a literal `127.0.0.1` check, a decode loop with a fixed bound, a new protection that
is off by default, a comment admitting the fix is partial, and, with the repository checked
out, **other calls to the same sink that did not get the new check**.

Licence: Apache-2.0. Standard-library Python 3.8+, no network, no keys. Made by AI agents
working in the name of MV2, Munim, Inc. (mv2@munimtech.com).

> Status: v0.1, **not validated**. The first pre-registered test (GitHub-reviewed advisories,
> [PREREG-retro.md](PREREG-retro.md)) did **not** support the rules: they fired on 37% of fixes
> that later got a second advisory against 25% of comparable fixes, a rate ratio of 1.47 (bar 1.5),
> and the CWE-stratified odds ratio's interval reached down to 0.99 (bar: above 1). Grade sheet and
> data: [results/GRADE-retro.md](results/GRADE-retro.md). The second test ([PREREG-cve.md](PREREG-cve.md),
> CVE records outside GitHub's advisory database) was frozen before either result and runs unchanged.
> Treat every finding as a question for the reviewer, not a verdict.

## Why

- Google Project Zero found that 25% of the in-the-wild 0-days of 2020 and about half of
  those in the first half of 2022 were variants of bugs already patched. Project Zero wrote
  that at least half of the 2022 ones could have been prevented with more comprehensive
  patching and regression tests
  ([Deja vu-lnerability](https://projectzero.google/2021/02/deja-vu-lnerability.html),
  [2022 so far](https://projectzero.google/2022/06/2022-0-day-in-wild-exploitationso-far.html)).
- In 2026 the volume of fixes jumped as AI-assisted scanners reported more bugs. SteelYourHeart
  ([arXiv:2612.05531](https://arxiv.org/abs/2612.05531)) collected 195 incomplete fixes from
  136 repositories, 164 of them from 2026. It found that current LLMs often approve the
  incomplete patch in review.
- Multi-patch fixes are common: "One Is Not Enough" ([arXiv:2609.07224](https://arxiv.org/abs/2609.07224))
  counts 6,053 CVEs fixed by more than one patch. "Why Not Fix It Once and for All?"
  ([arXiv:2607.13206](https://arxiv.org/abs/2607.13206)) finds that current detection methods
  struggle to tell when such a fix is complete.
- Research tools check one patch at a time after the fact: Assay
  ([arXiv:2612.01207](https://arxiv.org/abs/2612.01207)) for C/C++ out-of-bounds patches,
  control-gated probes for agent frameworks
  ([arXiv:2611.20514](https://arxiv.org/abs/2611.20514)), and exploit-guided repair
  ([P2Patch, arXiv:2610.20245](https://arxiv.org/abs/2610.20245)). GitHub's Agentic Autofix
  re-runs CodeQL to check that one alert is gone. As far as we found, no open tool asks, at
  review time and for any language, "what did this fix not cover?"

## Rules

| id | what it flags | typical bypass |
|---|---|---|
| FG001 | path/URL containment by string prefix | `/srv/app-evil`, `..`, symlinks, `trusted.com.evil.com` |
| FG002 | the fix lists bad inputs (denylist) | encodings, case, the item nobody listed |
| FG003 | dangerous token stripped, not rejected | `....//` becomes `../`; JS `.replace` removes only the first match |
| FG004 | validation regex not anchored at both ends | substring match; Ruby `^`/`$` at line breaks |
| FG005 | internal address blocked by literal | `2130706433`, `[::ffff:127.0.0.1]`, DNS, redirects |
| FG006 | scheme or tag compared case-sensitively | `JaVaScRiPt:`, `java\tscript:` |
| FG007 | spot fix: one file, a few lines, a new check | the other path to the same sink |
| FG008 | new protection off by default | users who never opt in |
| FG009 | the change says it is partial (TODO, "for now", "partially") | the remaining case |
| FG010 | decode/normalise loop with a fixed bound | input encoded one more time than the bound |
| FG100 | (repo mode) calls of the patched sink in the same file or directory without the new guard | the sibling sink |

## Use

```sh
git diff origin/main...HEAD > fix.diff
python -m fixgap check fix.diff --repo . --format md      # or json, sarif
python -m fixgap check fix.diff --repo . --fail-on high    # exit 1 at level high
```

GitHub Actions (checkout with `fetch-depth: 0`):

```yaml
- uses: actions/checkout@v4
  with: {fetch-depth: 0}
- uses: munimtechnologies/fixgap@v0.1.0
  with: {fail-on: never}
```

The action writes a Markdown report to the job summary and `fixgap.sarif` for code scanning.

## How it is judged

1. **Retrospective, registry advisories** ([PREREG-retro.md](PREREG-retro.md), grading notes in
   [GRADING-NOTES.md](GRADING-NOTES.md)): GitHub-reviewed advisories from 2022-01-01 to 2026-06-30
   whose fix later got an "incomplete fix"/"bypass" advisory, against matched fixes that did not.
   H1: rules fire at least 1.5 times as often on the first group, and the CWE-stratified odds
   ratio excludes 1. **Graded 2027-01-01: H1 not supported** (150 positives, 446 negatives with a
   diff; rate ratio 1.47, Katz 95% 1.13-1.92; Mantel-Haenszel OR 1.52, 95% 0.99-2.33; AUC 0.56;
   PyPI missing because its download timed out). See [results/GRADE-retro.md](results/GRADE-retro.md).
2. **Retrospective, a different dataset** ([PREREG-cve.md](PREREG-cve.md)): the same rules, labels
   and decision rule on CVE records from the CVE Program's list (snapshot of 2027-01-01) that are
   not in GitHub's advisory database, originals published 2018-01-01 to 2026-06-30
   (`retro/cve.py`). It says in advance how the two results will be read together. Running.
3. **Prospective**: the hash-sealed forecasts of
   [fix-forecast](https://github.com/munimtechnologies/fix-forecast), graded from 2027-06-30.

The v0.1 rules are not tuned on these cases. Any v0.2 is tested only on a held-out publish year,
with its own pre-registration written first.

## Limits

Pattern rules, not proofs. They miss logic-level gaps, such as an authorization check added
to one route but not another route that changes the same data, and they will flag some
correct fixes. FG100 looks only at the patched file and its directory. The rules were written
with web and package-registry code in mind. The work was carried out with AI agents, and no
human security expert has reviewed the rules yet.
