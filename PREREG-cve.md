# Pre-registration: second test of fixgap v0.1.0 on a different dataset (frozen 2027-01-01)

MV2, Munim, Inc. Made with AI agents working in MV2's name. Licence: CC BY 4.0 (text).

Written and frozen on 2027-01-01 at about 19:45 UTC, **before any result of either test exists**. At that
time the first test (`PREREG-retro.md`, job `fixgap-retro-v1`) was still running and had produced
no numbers. We had also not read any record of the dataset below. The job that runs this test
checks out the commit that first added this file, refuses to run if the rules differ from
release v0.1.0, and records the SHA-256 of this file and of the code in `results.json`
(`provenance.code_sha256`).

## Why a second test
The first test uses GitHub-reviewed advisories (package registries: PyPI, npm, Go, Maven,
RubyGems, Packagist, NuGet, crates.io). fixgap's rules were written with those ecosystems in
mind, and that test is not blind (see its "Known limits"). This test asks the same question of
security fixes that are **not** in GitHub's advisory database. Those are mostly C/C++, PHP and
Java projects that CVE Numbering Authorities other than GitHub describe. The rules, labels,
measures and decision rule stay the same. Only the data changes.

## Question
Do fixgap v0.1.0's diff rules (FG001-FG010, read from the fix diff alone) fire more often on
security fixes that later received a second CVE calling them incomplete or bypassed than on
comparable fixes that did not, among CVEs outside GitHub's advisory database?

## Data
- **CVE records:** the CVE Program's bulk archive
  `2027-01-01_all_CVEs_at_midnight.zip.zip`, attached to release `cve_2027-01-01_1800Z` of
  [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) (718,205,447 bytes; the GitHub API
  lists its digest as sha256 `7797a3c81f17feb97592296b3b06c72034d86ef8bddfecd4e7210d2f7146c194`).
  The job records the SHA-256 it downloads and whether it matches. If that URL no longer works,
  the job stops. There is no silent fallback: a later snapshot is a new, announced version.
- Only records with state PUBLISHED and a `datePublished` are read. Description = the English CNA
  description. CWEs = the CNA's `problemTypes`, or the ADP's (e.g. CISA) if the CNA gives none.
- **Outside GitHub's advisory database** (the eligibility rule for originals and negatives): the
  CVE id is not the id or an alias of any GHSA record in the OSV.dev exports for the 8 ecosystems
  of the first test (downloaded by the job, SHA-256 recorded), its assigner is not GitHub
  (`GitHub_M`), and no reference URL contains `GHSA-` or `/security/advisories/`.
- **Fix diffs:** same rule as the first test. `https://github.com/<owner>/<repo>/commit/<sha>.diff`
  for the first GitHub commit reference in the CNA references (a pull request diff if no commit
  is linked), at most 400 KB each. CVEs with no GitHub fix reference cannot enter.

## Labels (the first test's rule, with "package" defined for CVE records)
- **Positive:** an eligible CVE O published 2018-01-01 to 2026-06-30 with a GitHub fix reference,
  such that some later CVE F in the archive (eligible or not) (a) contains one of the follow-up
  phrases of fix-forecast `intake.py` v0.2.3 (the same regular expression as the first test),
  (b) names O's CVE id in its description or reference URLs, (c) was published after O, and
  (d) shares an affected "package" with O. For CVE records a package is an affected `product` or
  `packageName` (lower-cased, placeholders such as `n/a` dropped) or a GitHub repository
  (`owner/repo`) named in the references or the affected `repo` field.
- **Negative:** any other eligible CVE in the window with a GitHub fix reference.
- **Sampling:** at most 400 positives (seeded random if more). For each publish year, 3 negatives
  per positive, seeded random (seed 20270101). (CVE records have no ecosystem, so the stratum is
  the year alone.) A negative whose diff URL equals a positive's is dropped. Fetch order is
  shuffled so a rate limit or cap hits both groups alike. Code: `retro/cve.py`, which reuses the
  label, sampling, fetch and analysis functions of `retro/retro.py` unchanged.
- The window starts in 2018, not 2022 as in the first test, because fewer of these CVEs link a
  GitHub fix. A secondary line repeats the primary numbers for 2022 and later.

## Measures (fixed now, identical to the first test)
- **Primary:** share of fixes with diff score > 0 (any rule FG001-FG010 fired), positives vs
  negatives. Rate ratio with a Katz 95% interval. Mantel-Haenszel odds ratio stratified by the
  first test's ten CWE buckets, with a Robins-Breslow-Greenland 95% interval.
- **Secondary (reported, not decisive):** AUC of the diff score; share at level "high"; share
  with no test file changed; each rule's rate and rate ratio; repo mode FG100 for up to 50 fixes
  per arm (counts only).
- **Descriptive additions declared now (not decisive):** the rate-ratio ceiling 1/q, where q is
  the share of negatives flagged; the any-flag comparison without FG007; a Mantel-Haenszel odds
  ratio stratified by the diff's main language (the language with the most added source lines),
  because language is a likely confounder here; the primary numbers restricted to originals
  published 2022 or later; the median time from original to first follow-up.

## Hypothesis and decision rule (identical to the first test)
- **H1:** the primary rate ratio is at least 1.5 AND the lower end of the CWE-bucket
  Mantel-Haenszel interval is above 1. Otherwise H1 is not supported, and we say so.
- If fewer than 60 positives have a fetched diff, the result is report-only.

## How the two tests will be read together (declared before either result)
- Both support H1: the rules carry over beyond the package registries. This is still
  retrospective and not blind.
- The first supports H1 and this one does not: the rules do not carry over to these projects.
  The README will then say that fixgap v0.1 is only for registry-style web code.
- The first does not and this one does: reported as found, with no claim that the tool works.
  Neither test is re-run after the fact.
- Neither supports H1: fixgap v0.1's rules are not a useful signal. The tool stays published,
  labelled as failed, and any v0.2 needs a new pre-registration on a held-out publish year.
- Report-only in either: that test says nothing either way.

## Expectations and risks stated in advance
- The rules target web and registry code (paths, URLs, denylists, regexes, addresses). On C
  memory-safety fixes, FG001-FG006 and FG010 will rarely fire. Most flags will come from FG007
  (spot fix with a new guard call), which is broad. If the ceiling 1/q falls below 1.5, H1 cannot
  pass however good the rules are. The sheet will say so, next to the AUC and the odds ratios.
- **Label noise:** many second fixes never get a CVE with these phrases, and MITRE-era
  descriptions word things differently. Misclassified positives push the result toward no
  difference.
- **Product matching** on CVE records is looser than on GHSA package names. Rule (d) can miss
  links where the two CVEs name the product differently and share no GitHub repository.
- Only the first linked fix diff is read. Older originals have had longer to collect a follow-up.
  The year strata balance this between groups but do not remove it.
- **Not blind:** the rules' authors (AI agents) may have seen some of these cases in training.
  Neither test replaces the prospective one (fix-forecast's hash-sealed cohorts, graded from
  2027-06-30).

## Prior work checked (2027-01-01)
Multi-patch and incomplete-fix studies: Qi, Li and Wang, "Why Not Fix It Once and for All?"
([arXiv:2607.13206](https://arxiv.org/abs/2607.13206)), which looks at 1,646 multi-patch fix records
and tests whether detection methods can confirm complete remediation partway through a patch
sequence; Zhang et al., "One Is Not Enough"
([arXiv:2609.07224](https://arxiv.org/abs/2609.07224)), 6,053 multi-patch CVEs and the SPectre patch
finder; SteelYourHeart ([arXiv:2612.05531](https://arxiv.org/abs/2612.05531)); the Linux-kernel
incomplete-fix study ([arXiv:2511.17799](https://arxiv.org/abs/2511.17799)). None that we found
publishes a pre-registered test of an open, review-time rule set against later incomplete-fix
CVEs, and none tests the same rules on two independent advisory sources.

## What is published
`results/cve/results.json` and `results/cve/cases.jsonl` (CVE ids, labels, follow-up ids, strata, rule
hits, diff URLs, diff language) and a grade sheet, whichever way the result goes. All inputs are
public CVE records and public commits. No new vulnerability details are produced. FG100 sibling
lists are never published (same reason as the first test).
