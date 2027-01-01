# Pre-registration: retrospective test of fixgap v0.1 (frozen 2027-01-01)

MV2, Munim, Inc. Made with AI agents working in MV2's name. Licence: CC BY 4.0 (text).

Written and frozen before any result exists. The job that runs the test records the
SHA-256 of this file and of `fixgap/diff.py`, `fixgap/rules.py`, `retro/retro.py` and
`retro/stats.py` in `results.json` (`provenance.code_sha256`). Any later change to the
rules is a new version and a new test.

## Question
When an open-source project ships a security fix, do fixgap's diff rules (FG001-FG010,
read from the fix diff alone) fire more often on fixes that later received a second
advisory calling them incomplete or bypassed than on comparable fixes that did not?

## Data
- Advisories: the OSV.dev export of GitHub-reviewed advisories (`GHSA-*` records) for
  PyPI, npm, Go, Maven, RubyGems, Packagist, NuGet and crates.io, downloaded when the job
  runs. The SHA-256 of each zip is recorded.
- Fix diffs: `https://github.com/<owner>/<repo>/commit/<sha>.diff` for the first GitHub
  commit reference of each advisory (a pull request diff if no commit is linked), at most
  400 KB each.

## Labels
- Positive (the original fix needed a second fix): an advisory O published 2022-01-01 to
  2026-06-30 with a GitHub fix reference, such that some later advisory F (a) contains one of
  the follow-up phrases of fix-forecast `intake.py` v0.2.3 ("incomplete fix", "patch bypass",
  "bypass of the previous fix", "due to an incomplete", ...), (b) mentions one of O's ids
  (GHSA or CVE) in its text or reference URLs, (c) was published after O, and (d) shares an
  affected package name with O.
- Negative: any other advisory in the same window with a GitHub fix reference.
- Sampling: at most 400 positives (seeded random if more). For each (ecosystem, publish
  year) stratum, 3 negatives per positive, seeded random (seed 20270101). A negative whose diff
  URL equals a positive's is dropped. Fetch order is shuffled so any rate limit or cap hits
  both groups alike.

## Measures (fixed now)
- Primary: share of fixes with diff score > 0 (any rule FG001-FG010 fired), positives vs
  negatives. Rate ratio with a Katz 95% interval; Mantel-Haenszel odds ratio stratified by
  CWE bucket (path, injection, xss, ssrf_redirect, proto, authz, dos, memory, deser, other)
  with a Robins-Breslow-Greenland 95% interval. The CWE stratification asks whether the
  rules add anything beyond the vulnerability class, which is already known to predict
  bypasses.
- Secondary (reported, not decisive): AUC of the diff score; share at level "high"; share
  with no test file changed; each rule's rate and rate ratio.
- Repo mode (report only): for up to 50 positives and 50 negatives whose fix is a commit,
  the post-fix directories of the patched files are fetched from codeload.github.com (at most
  60 MB per tarball) and FG100 (unguarded sibling sink) is run. Rate of FG100, positives vs
  negatives.

## Hypothesis and decision rule
- H1: the primary rate ratio is at least 1.5 AND the lower end of the Mantel-Haenszel
  interval is above 1. Otherwise H1 is not supported, and we say so.
- If fewer than 60 positives have a fetched diff, the result is report-only.

## Known limits, stated in advance
- Not blind. The rules were written by AI agents from the published incomplete-fix literature
  and general knowledge, which may include some of these cases. A positive result here is a
  sanity check. The real test is prospective: fix-forecast's hash-sealed cohorts (graded from
  2027-06-30) and new fixes seen for the first time.
- Label noise. Many second fixes never get an advisory that uses these phrases, so some
  negatives are really positives. That pushes the result toward no difference.
- Newer originals (2026) have had less time to collect a follow-up. The year strata
  balance this between groups but do not remove it.
- Only the first linked fix diff is read. Multi-commit fixes are seen partly.
- No advisory from fix-forecast cohorts 0 or 1 (published December 2026 or later) can
  enter: the window ends 2026-06-30.

## What is published
`results.json` (all numbers above, provenance, hashes) and `cases.jsonl` (advisory ids,
labels, follow-up ids, strata, rule hits, diff URLs). All inputs are public advisories and
public commits. No new vulnerability details are produced. FG100 sibling lists are NOT
published for any repository: a sibling may be a live, unreported problem, and it goes only
to its maintainers through their security policy, after a human has checked it.
