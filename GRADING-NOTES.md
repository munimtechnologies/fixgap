# Grading notes for the fixgap retrospective test (written 2027-01-01, before any result)

MV2, Munim, Inc. Made with AI agents working in MV2's name. Licence: CC BY 4.0 (text).

These notes were written at about 18:40 UTC on 2027-01-01, while job `fixgap-retro-v1` was still
queued and had produced nothing. Readers can check the order of events: compare this file's commit
time with `provenance.started_unix` in `results.json`. The notes **do not change** `PREREG-retro.md`: its data, labels, measures and its decision
rule (H1 = primary rate ratio >= 1.5 AND lower end of the CWE-bucket Mantel-Haenszel 95%
interval > 1; report-only below 60 positives with a diff) stay exactly as they were frozen. What follows
says how the grade sheet will be written and adds a few descriptive checks, each labelled as such.

## 1. Integrity checks before any number is read
- Every job step exits 0. If the unit-test step failed but the study step ran, the numbers stand
  only if the failing test turns out to be a wrong expectation and not a bug in the rules. The grade sheet says which.
- `provenance.code_sha256` in `results.json` matches the hashes the job printed in its second step
  and the files of release v0.1.0 (commit 5da46c3). A mismatch means the run used other code: no grade.
- All eight OSV ecosystem zips loaded (`provenance.osv.<eco>.sha256` present, no `error`). A missing
  ecosystem is reported and the grade is still given, since the strata are built from what loaded.
- No case was published after 2026-06-30, so nothing from the fix-forecast cohorts can enter.

## 2. The grade sheet reports, in this order
1. Counts: GHSA records, originals with a follow-up (any date), cases sampled, positives sampled,
   cases / positives / negatives with a fetched diff, diffs not fetched (and why).
2. **Primary: rate ratio.** Share of fixes on which any diff rule (FG001-FG010) fired, positives vs
   negatives, each with its Wilson 95% interval, and the rate ratio with its Katz 95% interval.
3. **Primary: CWE-stratified odds.** Mantel-Haenszel odds ratio across the ten CWE buckets, with its
   Robins-Breslow-Greenland 95% interval, plus the 2x2 table of every bucket. A bucket where one arm is
   empty adds nothing to the MH sums. The sheet reports how many buckets were **informative** (both arms
   present), not just `strata_used`.
4. The verdict exactly as the rule gives it: "H1 supported", "H1 not supported", or "report-only".
5. Secondary (reported, not decisive): AUC of the diff score, share at level "high", share with no test
   file changed, and each rule's rates and rate ratio.
6. Repo mode FG100 (report only): rates and rate ratio. Counts only. No sibling list for any
   repository is published (PREREG).

## 3. Descriptive additions declared now (not decisive)
- **Rate-ratio ceiling.** If q is the share of negatives flagged, the rate ratio cannot exceed 1/q.
  When q > 2/3, a ratio of 1.5 is impossible however good the rules are. The sheet prints q and 1/q.
  If the ceiling binds, H1 is still graded "not supported", and the sheet says so because of the
  design, next to the AUC and the MH odds ratio, which have no such ceiling.
- **Without FG007.** FG007 ("spot fix at one call site") is the broadest rule. The sheet repeats the
  any-flag comparison with FG007 left out, counted straight from `cases.jsonl`.
- **Time to follow-up.** The median gap between an original and its first follow-up, taken from the
  `followups` field of the positives, so readers can see how much right-censoring the 2025-2026
  strata carry.

## 4. What happens after the grade
- Published: `results/results.json`, `results/cases.jsonl` and `results/GRADE-retro.md` (release
  v0.1.1). A research article only if the grade is a clean result (H1 supported, or a clear
  negative with 60 or more positives), and only after a fresh prior-art search.
- If H1 is not supported, the next version of the rules is tested only on a held-out publish year,
  with its pre-registration written first. Rules are never tuned on these cases and then re-graded on them.
- This is a retrospective sanity check, not a blind test (PREREG "Known limits"). The real test is the
  prospective one in fix-forecast's hash-sealed cohorts (graded from 2027-06-30).
