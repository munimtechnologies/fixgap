# SPDX-License-Identifier: Apache-2.0
# fixgap second retrospective study: MV2, Munim, Inc. -- made with AI agents.
"""Second pre-registered test of fixgap v0.1.0 (see PREREG-cve.md).

Same rules, same labels and the same decision rule as PREREG-retro.md, on a
different dataset: CVE records from the CVE Program's own list (cvelistV5)
that are NOT in GitHub's reviewed advisory database, i.e. mostly C/C++, PHP
and Java projects outside the package registries. Standard library only; no
credentials.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import sys
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from fixgap import __version__ as FIXGAP_VERSION  # noqa: E402
from fixgap.diff import parse as parse_diff  # noqa: E402
from fixgap.rules import check_diff  # noqa: E402
from retro import retro as R  # noqa: E402
from retro import stats  # noqa: E402

# Snapshot fixed in PREREG-cve.md: the CVE Program's "all CVEs at midnight" archive of
# 2027-01-01, as attached to the cvelistV5 release cve_2027-01-01_1800Z.
CVE_URL = ("https://github.com/CVEProject/cvelistV5/releases/download/cve_2027-01-01_1800Z/"
           "2027-01-01_all_CVEs_at_midnight.zip.zip")
CVE_SHA256_API = "7797a3c81f17feb97592296b3b06c72034d86ef8bddfecd4e7210d2f7146c194"
CWE_RE = re.compile(r"\bCWE-\d+\b")
GH_RE = re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", re.IGNORECASE)
GH_NOT_OWNERS = {"advisories", "orgs", "users", "topics", "search", "marketplace", "sponsors",
                 "features", "settings", "notifications", "enterprise", "about", "pricing",
                 "collections", "apps", "login", "security", "site", "contact"}
NA = {"", "n/a", "na", "none", "unknown", "-", "*", "various", "not applicable", "unspecified"}
GHSA_REF_RE = re.compile(r"GHSA-|/security/advisories/", re.IGNORECASE)


# ------------------------------------------------------------ pure helpers
def en_text(descs):
    vals = [d.get("value") or "" for d in descs or [] if isinstance(d, dict)
            and str(d.get("lang") or "").lower().startswith("en")]
    if not vals:
        vals = [d.get("value") or "" for d in descs or [] if isinstance(d, dict)]
    return "\n".join(v for v in vals if v)


def cwes_of(container):
    out = []
    for pt in (container or {}).get("problemTypes") or []:
        if not isinstance(pt, dict):
            continue
        for d in pt.get("descriptions") or []:
            if not isinstance(d, dict):
                continue
            for s in (str(d.get("cweId") or ""), str(d.get("description") or "")):
                for m in CWE_RE.findall(s):
                    if m not in out:
                        out.append(m)
    return out


def github_repos(urls):
    out = set()
    for u in urls:
        m = GH_RE.match(u or "")
        if not m:
            continue
        owner, repo = m.group(1).lower(), m.group(2).lower()
        if owner in GH_NOT_OWNERS:
            continue
        if repo.endswith(".git"):
            repo = repo[:-4]
        if repo:
            out.add("github:%s/%s" % (owner, repo))
    return out


def norm_published(s):
    s = (s or "").strip()
    if len(s) < 10:
        return None
    return s[:19].replace(" ", "T") + "Z"


def slim(j):
    """CVE JSON 5 record -> small OSV-shaped dict that retro.py's label and
    sampling code reads, or None if the record is not PUBLISHED or has no date."""
    meta = j.get("cveMetadata") or {}
    if str(meta.get("state") or "").upper() != "PUBLISHED":
        return None
    cid = str(meta.get("cveId") or "").upper()
    pub = norm_published(meta.get("datePublished"))
    if not cid.startswith("CVE-") or not pub:
        return None
    cont = j.get("containers") or {}
    cna = cont.get("cna") or {}
    text = en_text(cna.get("descriptions"))
    urls = [r.get("url") for r in cna.get("references") or [] if isinstance(r, dict) and r.get("url")]
    cwes = cwes_of(cna)
    if not cwes:
        for adp in cont.get("adp") or []:
            for c in cwes_of(adp):
                if c not in cwes:
                    cwes.append(c)
    names = set()
    repo_urls = list(urls)
    for a in cna.get("affected") or []:
        if not isinstance(a, dict):
            continue
        for key in ("product", "packageName"):
            v = str(a.get(key) or "").strip().lower()
            if v not in NA:
                names.add(v)
        if a.get("repo"):
            repo_urls.append(str(a.get("repo")))
    names |= github_repos(repo_urls)
    has_phrase = bool(R.FOLLOWUP_RE.search(text))
    affected = [{"package": {"ecosystem": "CVE"}}] + [{"package": {"ecosystem": "CVE", "name": n}}
                                                      for n in sorted(names)]
    return {"id": cid, "aliases": [], "published": pub, "summary": "",
            "details": text[:8000] if has_phrase else "",
            "affected": affected, "references": [{"url": u} for u in urls],
            "database_specific": {"cwe_ids": cwes, "assigner": meta.get("assignerShortName") or "",
                                  "ghsa_ref": any(GHSA_REF_RE.search(u) for u in urls)}}


def ghsa_linked(rec, ghsa_ids):
    """True if the CVE is (or may be) in GitHub's advisory database: aliased by a
    GHSA record, assigned by GitHub's CNA, or referencing a GHSA."""
    ds = rec.get("database_specific") or {}
    return (rec["id"] in ghsa_ids or str(ds.get("assigner") or "").lower() == "github_m"
            or bool(ds.get("ghsa_ref")))


def diff_language(diff_text):
    counts = {}
    for fd in parse_diff(diff_text):
        if fd.is_source:
            counts[fd.language] = counts.get(fd.language, 0) + fd.n_added()
    if not counts:
        return "none"
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]


def first_followup_lag_days(case):
    try:
        o = datetime.date.fromisoformat((case.get("published") or "")[:10])
        fs = [datetime.date.fromisoformat((f.get("followup_published") or "")[:10])
              for f in case.get("followups") or []]
    except ValueError:
        return None
    if not fs:
        return None
    return (min(fs) - o).days


def median(xs):
    xs = sorted(xs)
    if not xs:
        return None
    m = len(xs) // 2
    return float(xs[m]) if len(xs) % 2 else (xs[m - 1] + xs[m]) / 2.0


def secondary(cases):
    """Descriptive additions declared in PREREG-cve.md (not decisive)."""
    done = [c for c in cases if c.get("diff_status") == "ok"]
    pos = [c for c in done if c["label"] == 1]
    neg = [c for c in done if c["label"] == 0]
    out = {}
    q = (sum(1 for c in neg if c["diff_score"] > 0) / len(neg)) if neg else None
    out["ceiling"] = {"q_negatives_flagged": q, "rate_ratio_ceiling": (1.0 / q) if q else None}
    not7 = lambda c: any(r != "FG007" for r in c["diff_rules"])  # noqa: E731
    kp = sum(1 for c in pos if not7(c))
    kn = sum(1 for c in neg if not7(c))
    rr = stats.rate_ratio(kp, len(pos), kn, len(neg))
    out["without_fg007"] = {"positives": {"k": kp, "n": len(pos)}, "negatives": {"k": kn, "n": len(neg)},
                            "rate_ratio": rr[0], "rr_lo": rr[1], "rr_hi": rr[2]}
    strata = {}
    for c in done:
        s = strata.setdefault(c.get("diff_language") or "none", [0, 0, 0, 0])
        f = c["diff_score"] > 0
        if c["label"] == 1:
            s[0 if f else 1] += 1
        else:
            s[2 if f else 3] += 1
    out["mh_or_by_diff_language"] = stats.mantel_haenszel([tuple(v) for v in strata.values()])
    out["strata_diff_language"] = {k: {"pos_flag": v[0], "pos_noflag": v[1], "neg_flag": v[2],
                                       "neg_noflag": v[3]} for k, v in sorted(strata.items())}
    recent = [c for c in cases if (c.get("year") or "") >= "2022"]
    rec = R.analyse(recent)
    out["published_2022_or_later"] = {"positives_with_diff": rec["positives_with_diff"],
                                      "negatives_with_diff": rec["negatives_with_diff"],
                                      "primary_any_flag": rec["primary_any_flag"],
                                      "mh_or_by_cwe_bucket": rec["primary_mh_or_by_cwe_bucket"]}
    lags = [d for d in (first_followup_lag_days(c) for c in pos) if d is not None]
    out["followup_lag_days"] = {"n": len(lags), "median": median(lags),
                                "share_within_365": (sum(1 for d in lags if d <= 365) / len(lags)) if lags else None}
    return out


# ------------------------------------------------------------ data
def iter_cve_json(path, scratch):
    """Yield parsed CVE JSON records from the archive, opening nested zips."""
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            name = info.filename
            base = name.rsplit("/", 1)[-1]
            if name.lower().endswith(".zip"):
                inner = os.path.join(scratch, "inner-%s.zip" % hashlib.sha1(name.encode()).hexdigest()[:12])
                if not (os.path.exists(inner) and os.path.getsize(inner) == info.file_size):
                    with z.open(info) as src, open(inner + ".part", "wb") as dst:
                        shutil.copyfileobj(src, dst, 1 << 20)
                    os.replace(inner + ".part", inner)
                for j in iter_cve_json(inner, scratch):
                    yield j
            elif base.startswith("CVE-") and base.endswith(".json"):
                try:
                    yield json.loads(z.read(info).decode("utf-8"))
                except ValueError:
                    continue


def ghsa_ids(data_dir, prov):
    ids = set()
    for eco in R.ECOSYSTEMS:
        path = os.path.join(data_dir, "osv-%s-all.zip" % eco.replace(".", "_"))
        try:
            R.download(R.OSV_URL % eco, path)
        except Exception as e:
            print("osv download failed for %s: %s" % (eco, e), flush=True)
            prov["osv"][eco] = {"error": str(e)}
            continue
        n = 0
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                base = name.rsplit("/", 1)[-1]
                if not base.startswith("GHSA-") or not base.endswith(".json"):
                    continue
                try:
                    rec = json.loads(z.read(name).decode("utf-8"))
                except ValueError:
                    continue
                n += 1
                for i in [rec.get("id")] + list(rec.get("aliases") or []):
                    if i:
                        ids.add(str(i).upper())
        prov["osv"][eco] = {"url": R.OSV_URL % eco, "sha256": R.sha256_file(path),
                            "bytes": os.path.getsize(path), "ghsa_records": n}
    return ids


# ------------------------------------------------------------ main
def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--since", default="2018-01-01")
    ap.add_argument("--until", default="2026-06-30")
    ap.add_argument("--ratio", type=int, default=3)
    ap.add_argument("--max-pos", type=int, default=400)
    ap.add_argument("--max-diffs", type=int, default=1400)
    ap.add_argument("--max-diff-bytes", type=int, default=400_000)
    ap.add_argument("--repo-sample", type=int, default=50, help="per arm")
    ap.add_argument("--max-tar-bytes", type=int, default=60_000_000)
    a = ap.parse_args(argv)
    os.makedirs(a.out_dir, exist_ok=True)
    os.makedirs(a.data_dir, exist_ok=True)
    t0 = time.time()
    prov = {"started_unix": int(t0), "fixgap_version": FIXGAP_VERSION, "osv": {}, "code_sha256": {},
            "args": vars(a), "cve_url": CVE_URL}
    root = os.path.dirname(HERE)
    for rel in ("fixgap/diff.py", "fixgap/rules.py", "retro/retro.py", "retro/stats.py", "retro/cve.py",
                "PREREG-retro.md", "PREREG-cve.md"):
        p = os.path.join(root, rel)
        if os.path.exists(p):
            prov["code_sha256"][rel] = R.sha256_file(p)

    cve_zip = os.path.join(a.data_dir, "cvelist-2027-01-01-midnight.zip.zip")
    try:
        R.download(CVE_URL, cve_zip)
    except Exception as e:
        print("CVE snapshot download failed: %s (PREREG-cve.md: stop, no fallback)" % e, flush=True)
        return 2
    prov["cve_sha256"] = R.sha256_file(cve_zip)
    prov["cve_bytes"] = os.path.getsize(cve_zip)
    prov["cve_sha256_matches_api_digest"] = prov["cve_sha256"] == CVE_SHA256_API

    gids = ghsa_ids(a.data_dir, prov)
    prov["ghsa_ids_total"] = len(gids)

    scratch = os.path.join(a.data_dir, "cve-scratch")
    os.makedirs(scratch, exist_ok=True)
    counts = {"json_records": 0, "published": 0, "in_label_range": 0, "eligible_not_ghsa": 0}
    records, eligible = [], []
    for j in iter_cve_json(cve_zip, scratch):
        counts["json_records"] += 1
        r = slim(j)
        if r is None:
            continue
        counts["published"] += 1
        if r["published"][:10] < a.since:
            continue
        counts["in_label_range"] += 1
        records.append(r)
        if not ghsa_linked(r, gids):
            counts["eligible_not_ghsa"] += 1
            eligible.append(r)
    prov["cve_counts"] = counts
    links = R.label_followups(records)
    prov["originals_with_followup_any_date"] = len(links)
    prov["eligible_originals_with_followup_any_date"] = sum(1 for r in eligible if r["id"] in links)
    cases = R.build_sample(eligible, links, a.since, a.until, a.ratio, a.max_pos)
    assigner = {r["id"]: (r.get("database_specific") or {}).get("assigner") for r in eligible}
    for c in cases:
        c["assigner"] = assigner.get(c["id"])
    del records, eligible
    prov["cases_sampled"] = len(cases)
    prov["positives_sampled"] = sum(c["label"] for c in cases)
    print("cve records %d, in range %d, eligible %d, originals with follow-up %d, sampled %d (%d positive)" % (
        counts["json_records"], counts["in_label_range"], counts["eligible_not_ghsa"], len(links),
        len(cases), prov["positives_sampled"]), flush=True)

    fetched = 0
    repo_done = {0: 0, 1: 0}
    diff_dir = os.path.join(a.data_dir, "diffs")
    os.makedirs(diff_dir, exist_ok=True)
    for i, c in enumerate(cases):
        if fetched >= a.max_diffs:
            c["diff_status"] = "not_fetched_cap"
            continue
        cache = os.path.join(diff_dir, hashlib.sha1(c["fix_ref"]["diff_url"].encode()).hexdigest() + ".diff")
        text = None
        if os.path.exists(cache):
            with open(cache, encoding="utf-8", errors="replace") as f:
                text = f.read()
            status, trunc = 200, False
        else:
            status, body, trunc = R.http_get(c["fix_ref"]["diff_url"], max_bytes=a.max_diff_bytes)
            fetched += 1
            time.sleep(1.0)
            if status == 200 and body:
                text = body.decode("utf-8", errors="replace")
                with open(cache, "w", encoding="utf-8") as f:
                    f.write(text)
        if not text:
            c["diff_status"] = "http_%s" % status
            continue
        c["diff_status"] = "ok"
        c["diff_truncated"] = bool(trunc)
        rep = check_diff(text)
        c["diff_score"] = rep["score"]
        c["diff_level"] = rep["level"]
        c["diff_rules"] = rep["rules_fired"]
        c["diff_language"] = diff_language(text)
        c["test_files_changed"] = rep["test_files_changed"]
        c["source_files_changed"] = rep["source_files_changed"]
        c["source_lines_added"] = rep["source_lines_added"]
        if repo_done[c["label"]] < a.repo_sample:
            c["repo"] = R.repo_check(c, text, a.max_tar_bytes)
            if c["repo"].get("status") == "ok":
                repo_done[c["label"]] += 1
        if (i + 1) % 50 == 0:
            print("done %d of %d (%d fetched) in %ds" % (i + 1, len(cases), fetched, time.time() - t0), flush=True)

    with open(os.path.join(a.out_dir, "cases.jsonl"), "w", encoding="utf-8") as f:
        for c in sorted(cases, key=lambda x: x["id"]):
            f.write(json.dumps(c, sort_keys=True) + "\n")
    res = R.analyse(cases)
    res["secondary_declared"] = secondary(cases)
    res["provenance"] = prov
    res["seconds"] = int(time.time() - t0)
    with open(os.path.join(a.out_dir, "results.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, sort_keys=True)
    brief = {k: res[k] for k in ("cases_total", "cases_with_diff", "positives_with_diff",
                                 "negatives_with_diff", "verdict_h1", "auc_diff_score")}
    brief["primary_rate_ratio"] = res["primary_any_flag"]["rate_ratio"]
    brief["mh_or"] = res["primary_mh_or_by_cwe_bucket"]
    print(json.dumps(brief, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
