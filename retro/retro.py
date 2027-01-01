# SPDX-License-Identifier: Apache-2.0
# fixgap retrospective study: MV2, Munim, Inc. -- made with AI agents.
"""Retrospective test of fixgap (see PREREG-retro.md).

Question: do fixgap's diff rules fire more often on security fixes that later
got a second advisory (an "incomplete fix" / "bypass" follow-up) than on
matched fixes that did not?

Data: the OSV.dev export of GitHub-reviewed advisories (GHSA-*), one zip per
ecosystem, and the public fix commits the advisories link to. Standard
library only; no credentials.
"""
import argparse
import hashlib
import io
import json
import os
import random
import re
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from fixgap import __version__ as FIXGAP_VERSION  # noqa: E402
from fixgap.rules import check_diff  # noqa: E402
from retro import stats  # noqa: E402

UA = "fixgap-retro/0.1 (+https://github.com/munimtechnologies/fixgap)"
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/%s/all.zip"
ECOSYSTEMS = ["PyPI", "npm", "Go", "Maven", "RubyGems", "Packagist", "NuGet", "crates.io"]
SEED = 20270101

COMMIT_RE = re.compile(
    r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/commit/([0-9a-fA-F]{7,40})")
PULL_RE = re.compile(
    r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/(\d+)")
ID_RE = re.compile(r"\b(CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b", re.IGNORECASE)
# same phrase list as fix-forecast intake.py (v0.2.3)
FOLLOWUP_RE = re.compile(
    r"(incomplete (?:security )?(?:fix|patch|mitigation|remediation)"
    r"|insufficient (?:fix|patch)"
    r"|patch bypass|fix bypass"
    r"|bypass(?:es|ed|ing)? (?:of |for )?(?:the )?(?:previous |prior |original |earlier )?(?:fix|patch|mitigation)"
    r"|(?:fix|patch) for (?:CVE|GHSA)-\S+ (?:was|is) incomplete"
    r"|due to an incomplete)",
    re.IGNORECASE)

CWE_BUCKETS = [
    ("path", {"CWE-22", "CWE-23", "CWE-24", "CWE-35", "CWE-36", "CWE-59", "CWE-73"}),
    ("injection", {"CWE-74", "CWE-77", "CWE-78", "CWE-88", "CWE-94", "CWE-95", "CWE-917",
                   "CWE-1336", "CWE-89", "CWE-943", "CWE-90", "CWE-91", "CWE-643"}),
    ("xss", {"CWE-79", "CWE-80", "CWE-83", "CWE-87", "CWE-116"}),
    ("ssrf_redirect", {"CWE-918", "CWE-601"}),
    ("proto", {"CWE-1321", "CWE-915"}),
    ("authz", {"CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863", "CWE-287", "CWE-306",
               "CWE-269", "CWE-732", "CWE-288", "CWE-290", "CWE-352", "CWE-346"}),
    ("dos", {"CWE-400", "CWE-407", "CWE-770", "CWE-1333", "CWE-674", "CWE-834", "CWE-835",
             "CWE-789", "CWE-409"}),
    ("memory", {"CWE-119", "CWE-120", "CWE-125", "CWE-787", "CWE-416", "CWE-190", "CWE-476"}),
    ("deser", {"CWE-502"}),
]


# ------------------------------------------------------------ pure helpers
def cwe_bucket(cwes):
    s = set(cwes or [])
    for name, ids in CWE_BUCKETS:
        if s & ids:
            return name
    return "other"


def own_ids(rec):
    return {i.upper() for i in [rec.get("id")] + list(rec.get("aliases") or []) if i}


def packages(rec):
    out = set()
    for a in rec.get("affected") or []:
        p = a.get("package") or {}
        if p.get("name"):
            out.add(p["name"].lower())
    return out


def primary_ecosystem(rec):
    for a in rec.get("affected") or []:
        p = a.get("package") or {}
        if p.get("ecosystem"):
            return p["ecosystem"].split(":")[0]
    return "unknown"


def ref_urls(rec):
    return [r.get("url") for r in rec.get("references") or [] if isinstance(r, dict) and r.get("url")]


def choose_fix_ref(rec):
    """First GitHub commit reference, else first pull request. Returns dict or None."""
    pulls = []
    for url in ref_urls(rec):
        m = COMMIT_RE.search(url)
        if m:
            o, r, sha = m.group(1), m.group(2), m.group(3).lower()
            r = r[:-4] if r.endswith(".git") else r
            return {"kind": "commit", "owner": o, "repo": r, "ref": sha,
                    "diff_url": "https://github.com/%s/%s/commit/%s.diff" % (o, r, sha)}
        m = PULL_RE.search(url)
        if m:
            o, r, num = m.group(1), m.group(2), m.group(3)
            pulls.append({"kind": "pull", "owner": o, "repo": r, "ref": num,
                          "diff_url": "https://github.com/%s/%s/pull/%s.diff" % (o, r, num)})
    return pulls[0] if pulls else None


def label_followups(records):
    """Map original advisory id -> list of follow-up links. A record F is a
    follow-up of O when F's summary/details contain a follow-up phrase, F's
    text or reference URLs mention one of O's ids, O was published before F,
    and the two share an affected package name."""
    by_id = {}
    for r in records:
        for i in own_ids(r):
            by_id.setdefault(i, []).append(r)
    links = {}
    for f in records:
        text = (f.get("summary") or "") + "\n" + (f.get("details") or "")
        phrases = sorted({m.group(0).lower() for m in FOLLOWUP_RE.finditer(text)})
        if not phrases:
            continue
        mentioned = {m.upper() for m in ID_RE.findall(text + "\n" + "\n".join(ref_urls(f)))}
        mentioned -= own_ids(f)
        fp = packages(f)
        for mid in sorted(mentioned):
            for o in by_id.get(mid, []):
                if o.get("id") == f.get("id"):
                    continue
                if not (o.get("published") or "") < (f.get("published") or ""):
                    continue
                if not (packages(o) & fp):
                    continue
                lst = links.setdefault(o["id"], [])
                if not any(x["followup"] == f["id"] for x in lst):
                    lst.append({"followup": f["id"], "followup_published": f.get("published"),
                                "phrases": phrases, "via": mid})
    return links


def in_window(rec, since, until):
    d = (rec.get("published") or "")[:10]
    return bool(d) and since <= d <= until


def build_sample(records, links, since, until, ratio, max_pos, seed=SEED):
    """Positives: originals in the window with a fix ref and a follow-up link.
    Negatives: other in-window advisories with a fix ref, drawn per
    (ecosystem, year) stratum, `ratio` per positive, never sharing a diff URL
    with a positive. Returns list of case dicts in a shuffled fetch order."""
    rng = random.Random(seed)
    cands = []
    for r in records:
        if not in_window(r, since, until):
            continue
        ref = choose_fix_ref(r)
        if not ref:
            continue
        cands.append((r, ref))
    pos = [(r, ref) for r, ref in cands if r["id"] in links]
    rng.shuffle(pos)
    pos = sorted(pos[:max_pos], key=lambda x: x[0]["id"])
    pos_urls = {ref["diff_url"] for _, ref in pos}
    strata = {}
    for r, ref in pos:
        k = (primary_ecosystem(r), (r.get("published") or "")[:4])
        strata[k] = strata.get(k, 0) + 1
    pool = {}
    seen_urls = set(pos_urls)
    for r, ref in sorted(cands, key=lambda x: x[0]["id"]):
        if r["id"] in links or ref["diff_url"] in pos_urls:
            continue
        k = (primary_ecosystem(r), (r.get("published") or "")[:4])
        if k in strata:
            pool.setdefault(k, []).append((r, ref))
    neg = []
    for k in sorted(strata):
        items = pool.get(k, [])
        rng.shuffle(items)
        want = ratio * strata[k]
        for r, ref in items:
            if len([1 for x in neg if x[2] == k]) >= want:
                break
            if ref["diff_url"] in seen_urls:
                continue
            seen_urls.add(ref["diff_url"])
            neg.append((r, ref, k))
    cases = []
    for r, ref in pos:
        cases.append(make_case(r, ref, 1, links.get(r["id"], [])))
    for r, ref, _ in neg:
        cases.append(make_case(r, ref, 0, []))
    rng.shuffle(cases)
    return cases


def make_case(r, ref, label, link):
    cwes = list(((r.get("database_specific") or {}).get("cwe_ids")) or [])
    return {"id": r["id"], "aliases": sorted(r.get("aliases") or []), "label": label,
            "published": r.get("published"), "ecosystem": primary_ecosystem(r),
            "year": (r.get("published") or "")[:4], "cwes": cwes, "cwe_bucket": cwe_bucket(cwes),
            "severity": (r.get("database_specific") or {}).get("severity"),
            "fix_ref": ref, "followups": link}


def safe_member_name(name):
    """Strip the tarball's top folder; refuse absolute or parent paths."""
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]
    if len(parts) < 2 or any(p == ".." for p in parts):
        return None
    return "/".join(parts[1:])


# ------------------------------------------------------------ network
def http_get(url, max_bytes=None, tries=4, timeout=90):
    last = None
    for attempt in range(tries):
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                if max_bytes:
                    body = r.read(max_bytes + 1)
                    return r.status, body[:max_bytes], len(body) > max_bytes
                return r.status, r.read(), False
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (403, 429):
                ra = e.headers.get("Retry-After")
                wait = int(ra) if ra and ra.isdigit() else 60 * (attempt + 1)
                if wait > 1500:
                    return e.code, b"", False
                print("rate limited on %s; sleeping %ds" % (url, wait), flush=True)
                time.sleep(wait)
                continue
            if e.code in (404, 410, 422, 451):
                return e.code, b"", False
            time.sleep(5 * (attempt + 1))
        except Exception as e:  # network hiccup
            last = e
            time.sleep(5 * (attempt + 1))
    print("giving up on %s: %s" % (url, last), flush=True)
    return 0, b"", False


def download(url, path):
    if os.path.exists(path) and os.path.getsize(path) > 0:
        return
    tmp = path + ".part"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=300) as r, open(tmp, "wb") as f:
        shutil.copyfileobj(r, f, 1 << 20)
    os.replace(tmp, path)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_osv(data_dir, prov):
    recs = {}
    for eco in ECOSYSTEMS:
        path = os.path.join(data_dir, "osv-%s-all.zip" % eco.replace(".", "_"))
        try:
            download(OSV_URL % eco, path)
        except Exception as e:
            print("osv download failed for %s: %s" % (eco, e), flush=True)
            prov["osv"][eco] = {"error": str(e)}
            continue
        n_ghsa = 0
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                base = name.rsplit("/", 1)[-1]
                if not base.startswith("GHSA-") or not base.endswith(".json"):
                    continue
                try:
                    rec = json.loads(z.read(name).decode("utf-8"))
                except ValueError:
                    continue
                if rec.get("withdrawn"):
                    continue
                if (rec.get("database_specific") or {}).get("github_reviewed") is False:
                    continue
                n_ghsa += 1
                old = recs.get(rec["id"])
                if old:
                    old.setdefault("affected", []).extend(rec.get("affected") or [])
                else:
                    recs[rec["id"]] = rec
        prov["osv"][eco] = {"url": OSV_URL % eco, "sha256": sha256_file(path),
                            "bytes": os.path.getsize(path), "ghsa_records": n_ghsa}
    return list(recs.values())


def repo_check(case, diff_text, max_tar_bytes):
    """Fetch the post-fix tree (only the patched files' directories) and run
    fixgap with the sibling-sink scan. Returns a small dict."""
    ref = case["fix_ref"]
    if ref["kind"] != "commit":
        return {"status": "skipped_pull"}
    from fixgap.diff import parse
    dirs = set()
    for fd in parse(diff_text):
        if fd.is_source and fd.path:
            dirs.add(os.path.dirname(fd.path))
    if not dirs:
        return {"status": "no_source_dirs"}
    url = "https://codeload.github.com/%s/%s/tar.gz/%s" % (ref["owner"], ref["repo"], ref["ref"])
    status, body, trunc = http_get(url, max_bytes=max_tar_bytes, tries=2, timeout=180)
    if status != 200 or not body:
        return {"status": "http_%s" % status}
    if trunc:
        return {"status": "too_big"}
    tmp = tempfile.mkdtemp(prefix="fixgap-")
    try:
        n = 0
        with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tf:
            for m in tf:
                if not m.isfile():
                    continue
                rel = safe_member_name(m.name)
                if rel is None or os.path.dirname(rel) not in dirs:
                    continue
                src = tf.extractfile(m)
                if src is None:
                    continue
                dest = os.path.join(tmp, *rel.split("/"))
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, "wb") as f:
                    f.write(src.read(2_000_000))
                n += 1
        rep = check_diff(diff_text, repo_dir=tmp)
        return {"status": "ok", "files_extracted": n, "fg100": "FG100" in rep["rules_fired"],
                "siblings_total": rep["siblings_total"], "score_repo": rep["score"]}
    except (tarfile.TarError, OSError, EOFError) as e:
        return {"status": "tar_error", "error": str(e)[:200]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------ analysis
DIFF_RULES = ["FG001", "FG002", "FG003", "FG004", "FG005", "FG006", "FG007", "FG008",
              "FG009", "FG010"]


def analyse(cases):
    done = [c for c in cases if c.get("diff_status") == "ok"]
    pos = [c for c in done if c["label"] == 1]
    neg = [c for c in done if c["label"] == 0]
    out = {"cases_total": len(cases), "cases_with_diff": len(done),
           "positives_with_diff": len(pos), "negatives_with_diff": len(neg)}

    def rate(group, key):
        k = sum(1 for c in group if key(c))
        p, lo, hi = stats.wilson(k, len(group))
        return {"k": k, "n": len(group), "p": p, "lo": lo, "hi": hi}

    def compare(key):
        a, b = rate(pos, key), rate(neg, key)
        rr = stats.rate_ratio(a["k"], a["n"], b["k"], b["n"])
        return {"positives": a, "negatives": b, "rate_ratio": rr[0], "rr_lo": rr[1], "rr_hi": rr[2]}

    any_flag = lambda c: c["diff_score"] > 0  # noqa: E731
    out["primary_any_flag"] = compare(any_flag)
    strata = {}
    for c in done:
        s = strata.setdefault(c["cwe_bucket"], [0, 0, 0, 0])
        f = any_flag(c)
        if c["label"] == 1:
            s[0 if f else 1] += 1
        else:
            s[2 if f else 3] += 1
    out["primary_mh_or_by_cwe_bucket"] = stats.mantel_haenszel([tuple(v) for v in strata.values()])
    out["strata_cwe_bucket"] = {k: {"pos_flag": v[0], "pos_noflag": v[1], "neg_flag": v[2],
                                    "neg_noflag": v[3]} for k, v in sorted(strata.items())}
    out["auc_diff_score"] = stats.auc([c["diff_score"] for c in pos], [c["diff_score"] for c in neg])
    out["level_high"] = compare(lambda c: c["diff_level"] == "high")
    out["no_test_changed"] = compare(lambda c: c["test_files_changed"] == 0)
    out["per_rule"] = {r: compare(lambda c, r=r: r in c["diff_rules"]) for r in DIFF_RULES}
    rm = [c for c in done if (c.get("repo") or {}).get("status") == "ok"]
    rpos = [c for c in rm if c["label"] == 1]
    rneg = [c for c in rm if c["label"] == 0]
    ka = sum(1 for c in rpos if c["repo"]["fg100"])
    kb = sum(1 for c in rneg if c["repo"]["fg100"])
    rr = stats.rate_ratio(ka, len(rpos), kb, len(rneg))
    out["repo_mode_fg100"] = {"positives": {"k": ka, "n": len(rpos)}, "negatives": {"k": kb, "n": len(rneg)},
                              "rate_ratio": rr[0], "rr_lo": rr[1], "rr_hi": rr[2]}
    p = out["primary_any_flag"]
    mh = out["primary_mh_or_by_cwe_bucket"]
    if len(pos) < 60:
        verdict = "report-only (fewer than 60 positives with a diff)"
    elif p["rate_ratio"] is not None and p["rate_ratio"] >= 1.5 and mh["lo"] is not None and mh["lo"] > 1:
        verdict = "H1 supported"
    else:
        verdict = "H1 not supported"
    out["verdict_h1"] = verdict
    return out


# ------------------------------------------------------------ main
def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--since", default="2022-01-01")
    ap.add_argument("--until", default="2026-06-30")
    ap.add_argument("--ratio", type=int, default=3)
    ap.add_argument("--max-pos", type=int, default=400)
    ap.add_argument("--max-diffs", type=int, default=1400)
    ap.add_argument("--max-diff-bytes", type=int, default=400_000)
    ap.add_argument("--repo-sample", type=int, default=50, help="per arm")
    ap.add_argument("--max-tar-bytes", type=int, default=60_000_000)
    ap.add_argument("--prereg", default=os.path.join(os.path.dirname(HERE), "PREREG-retro.md"))
    a = ap.parse_args(argv)
    os.makedirs(a.out_dir, exist_ok=True)
    os.makedirs(a.data_dir, exist_ok=True)
    t0 = time.time()
    prov = {"started_unix": int(t0), "fixgap_version": FIXGAP_VERSION, "osv": {}, "code_sha256": {},
            "args": vars(a)}
    root = os.path.dirname(HERE)
    for rel in ("fixgap/diff.py", "fixgap/rules.py", "retro/retro.py", "retro/stats.py", "PREREG-retro.md"):
        p = os.path.join(root, rel)
        if os.path.exists(p):
            prov["code_sha256"][rel] = sha256_file(p)

    records = load_osv(a.data_dir, prov)
    prov["ghsa_records_total"] = len(records)
    links = label_followups(records)
    prov["originals_with_followup_any_date"] = len(links)
    cases = build_sample(records, links, a.since, a.until, a.ratio, a.max_pos)
    prov["cases_sampled"] = len(cases)
    prov["positives_sampled"] = sum(c["label"] for c in cases)
    print("records %d, originals with follow-up %d, sampled %d (%d positive)" % (
        len(records), len(links), len(cases), prov["positives_sampled"]), flush=True)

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
            status, body, trunc = http_get(c["fix_ref"]["diff_url"], max_bytes=a.max_diff_bytes)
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
        c["test_files_changed"] = rep["test_files_changed"]
        c["source_files_changed"] = rep["source_files_changed"]
        c["source_lines_added"] = rep["source_lines_added"]
        if repo_done[c["label"]] < a.repo_sample:
            c["repo"] = repo_check(c, text, a.max_tar_bytes)
            if c["repo"].get("status") == "ok":
                repo_done[c["label"]] += 1
        if (i + 1) % 50 == 0:
            print("done %d of %d (%d fetched) in %ds" % (i + 1, len(cases), fetched, time.time() - t0), flush=True)

    with open(os.path.join(a.out_dir, "cases.jsonl"), "w", encoding="utf-8") as f:
        for c in sorted(cases, key=lambda x: x["id"]):
            f.write(json.dumps(c, sort_keys=True) + "\n")
    res = analyse(cases)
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
