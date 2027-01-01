# Grade sheet: fixgap retrospective test (v0.1 rules)

MV2, Munim, Inc. Made with AI agents working in MV2's name; no human expert has checked it yet.
Licence: CC BY 4.0 (text). Graded 2027-01-01 (about 22:20 UTC) under `PREREG-retro.md` (frozen 2027-01-01) and
`GRADING-NOTES.md` (committed 18:17 UTC, before the result). Job `fixgap-retro-v1`, ran 2027-01-01 18:16:11..19:16:50 UTC
(`provenance.started_unix` 1798827372).

**Verdict: H1 not supported.** Both parts of the rule were missed narrowly: rate ratio 1.47 (bar 1.5), lower end of the
CWE-stratified odds-ratio interval 0.99 (bar: above 1). Under the frozen rule a near miss is a miss.

## Integrity
| Check | Result |
|---|---|
| Job steps (unit tests / hashes / study) | 0 / 0 / 0 (24 unit tests passed) |
| Code hashes match release v0.1.0 | Yes: the 5 hashes the job printed equal `provenance.code_sha256` (below); the job's workdir is the folder committed as v0.1.0 (commit 5da46c3). The GitHub copy was not re-hashed in this run; the second test's job hashes the same files from a fresh clone and will confirm it. |
| OSV ecosystems loaded (of 8) | **7 of 8. PyPI failed** ("The read operation timed out"). Deviation from the PREREG data section; graded anyway, as GRADING-NOTES declared in advance. The test covers Go, Maven, NuGet, Packagist, RubyGems, crates.io and npm. |
| Cases published after 2026-06-30 | 0 (must be 0) |

Hashes (SHA-256): `fixgap/diff.py` 5f165100e0e8c16a259c61c57b35197041442a813e98b9eb0815ebbd062500f8,
`fixgap/rules.py` 5269e83d7e6f8eeb3d7a764b0cd00e9db25eec5b48cd60a8d055cfe37800972b,
`retro/retro.py` 78a0cba4cb871e28f4a766fd5ee905262898cb0504f044bdf3281837c6c1b6fb,
`retro/stats.py` 7e057e7341bd9713eb444c445670049d1e31fadccdb4d11c7177f7a7ce661831,
`PREREG-retro.md` 89678e9419ab1b4e58dfeb535cc1fb66acc4da5bd45abe92904d8b118f75e2b1.

## Counts
| | Value |
|---|---|
| GitHub-reviewed advisories read | 30,780 (per-ecosystem counts sum to 31,101; advisories listed in more than one ecosystem are counted once) |
| Originals with a follow-up advisory (any date) | 284 |
| Cases sampled (positives) | 600 (150) |
| Cases with a fetched diff | 596 |
| Positives / negatives with a diff | 150 / 446 |
| Diffs not fetched (cap / HTTP) | 0 / 4 (all HTTP 404, all negatives) |

## Primary 1: rate ratio (any rule FG001-FG010 fired)
| Arm | Flagged | Share (Wilson 95%) |
|---|---|---|
| Positives (later got a second advisory) | 55/150 | 0.367 (0.294-0.446) |
| Negatives | 111/446 | 0.249 (0.211-0.291) |

Rate ratio **1.473** (Katz 95%: 1.130-1.920). Threshold: 1.5.
Ceiling (descriptive): negatives' share q = 0.249, so the ratio cannot exceed 1/q = 4.02. The ceiling does not bind:
the rules had room to reach 1.5 and did not.

## Primary 2: CWE-stratified odds
Mantel-Haenszel odds ratio **1.520** (Robins-Breslow-Greenland 95%: 0.991-2.333);
10 buckets used, 10 informative (both arms present). Rule: lower end > 1. (Checked by hand from the table below:
sum of a*d/n = 24.98, sum of b*c/n = 16.43, ratio 1.520.)

| CWE bucket | Pos flagged | Pos not | Neg flagged | Neg not |
|---|---|---|---|---|
| authz | 4 | 9 | 27 | 70 |
| deser | 0 | 2 | 2 | 2 |
| dos | 2 | 13 | 2 | 22 |
| injection | 5 | 21 | 12 | 35 |
| memory | 1 | 2 | 1 | 5 |
| other | 8 | 19 | 27 | 113 |
| path | 14 | 8 | 16 | 15 |
| proto | 2 | 3 | 2 | 8 |
| ssrf_redirect | 14 | 9 | 12 | 17 |
| xss | 5 | 9 | 10 | 48 |

## Decision
H1 needs rate ratio >= 1.5 (**no**: 1.473) AND MH lower end > 1 (**no**: 0.991), with at least 60 positives
with a diff (**yes**: 150). **H1 not supported.** The crude rate ratio's interval excludes 1, so the rules do fire
somewhat more often on fixes that later needed a second fix (37% against 25%), but the effect is smaller than the bar
set in advance and is not clearly separable from the vulnerability class once the comparison is stratified by CWE
bucket. fixgap v0.1 is not validated by this test.

## Secondary (not decisive)
- AUC of the diff score: 0.564
- Level "high": positives 11/150 (0.073), negatives 23/446 (0.052), ratio 1.42 (0.71-2.85)
- No test file changed: positives 60/150 (0.400), negatives 178/446 (0.399), ratio 1.00 (0.80-1.26)
- Without FG007 (descriptive, declared before the result; cannot change the verdict): positives 49/150 (0.327),
  negatives 91/446 (0.204), ratio 1.60 (Katz 1.19-2.15). Arithmetic: RR = (49/150)/(91/446) = 21854/13650 = 1.601;
  se = sqrt(1/49 - 1/150 + 1/91 - 1/446) = 0.1500; CI = 1.601 x exp(-/+ 1.96 x 0.1500). Counted with Grep on
  `results/cases.jsonl` (diff fetched, any of FG001-FG006, FG008-FG010 in `diff_rules`). The stratified odds ratio
  was not recomputed without FG007 (not declared). Dropping a rule after seeing the data is exactly the kind of
  tuning the pre-registration forbids, so this line is a lead for a new, separately pre-registered test, not a result.
- Follow-up lag (a **sample**: the first 40 positives in id order; earliest listed follow-up; whole days): 31 of 40
  (78%) got their first follow-up within 365 days; median 124.5 days; range 0 to about 1,300 days. 8 of the 9 slower
  ones are originals from 2022-2024. Not computed over all 150 (no shell in the grading run).

| Rule | Positives | Negatives | Ratio (Katz 95%) |
|---|---|---|---|
| FG001 prefix containment | 15/150 | 30/446 | 1.49 (0.82-2.69) |
| FG002 denylist | 17/150 | 28/446 | 1.81 (1.02-3.20) |
| FG003 strip not reject | 1/150 | 3/446 | 0.99 (0.10-9.46) |
| FG004 unanchored regex | 15/150 | 18/446 | 2.48 (1.28-4.79) |
| FG005 literal address | 4/150 | 3/446 | 3.96 (0.90-17.5) |
| FG006 case-sensitive scheme | 0/150 | 1/446 | n/a (no positive hit) |
| FG007 spot fix | 8/150 | 24/446 | 0.99 (0.46-2.16) |
| FG008 off by default | 4/150 | 16/446 | 0.74 (0.25-2.19) |
| FG009 admitted partial | 8/150 | 25/446 | 0.95 (0.44-2.06) |
| FG010 bounded decode loop | 0/150 | 1/446 | n/a (no positive hit) |

Ten rules, ten intervals, no correction for multiple comparisons: FG002 and FG004 are leads, not findings.

## Repo mode FG100 (report only)
Positives 3/50, negatives 2/50, ratio 1.5 (0.26-8.60). Counts only: the sibling call sites are not
published for any repository, because some may be live problems. They go to maintainers only through
their security policy, after a human has checked them.

## What follows (declared before the result)
- The v0.1 rules are not changed and re-graded on these cases. Any v0.2 is tested only on a held-out publish
  year, with its own pre-registration written first.
- The second test (`PREREG-cve.md`, CVE records outside GitHub's advisory database) runs unchanged. With this test
  "not supported", its own declared reading leaves two outcomes: if it supports H1, "reported as found, with no
  claim that the tool works"; if it does not, "fixgap v0.1's rules are not a useful signal", and the tool stays
  published, labelled as failed.

## Limits
Retrospective and not blind: the rules were written from the published incomplete-fix literature, which may
cover some of these cases. Labels are noisy, because many second fixes never get an advisory that says so, and
this noise pushes the result toward no difference. Fixes from 2025-2026 have had less time to collect a
follow-up. Only the first linked fix diff is read. PyPI advisories are missing from this run (download timeout).
The prospective test is fix-forecast's hash-sealed cohorts (graded from 2027-06-30).

Files: `results/results.json`, `results/cases.jsonl` (same folder; byte-exact job outputs).
