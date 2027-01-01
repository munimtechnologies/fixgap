# SPDX-License-Identifier: Apache-2.0
# fixgap retrospective study: MV2, Munim, Inc. -- made with AI agents.
"""Small statistics helpers (standard library only)."""
import math

Z95 = 1.959963984540054


def wilson(k, n, z=Z95):
    """Wilson score interval for k successes out of n. Returns (p, lo, hi)."""
    if n <= 0:
        return (None, None, None)
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (p, max(0.0, centre - half), min(1.0, centre + half))


def rate_ratio(k1, n1, k2, n2, z=Z95):
    """Ratio of proportions k1/n1 over k2/n2 with a Katz log interval."""
    if n1 <= 0 or n2 <= 0 or k1 <= 0 or k2 <= 0:
        return (None, None, None)
    rr = (k1 / n1) / (k2 / n2)
    se = math.sqrt(1.0 / k1 - 1.0 / n1 + 1.0 / k2 - 1.0 / n2)
    return (rr, rr * math.exp(-z * se), rr * math.exp(z * se))


def mantel_haenszel(strata, z=Z95):
    """Mantel-Haenszel common odds ratio over 2x2 strata (a, b, c, d):
    a = positives flagged, b = positives not flagged, c = negatives flagged,
    d = negatives not flagged. Robins-Breslow-Greenland interval.
    Returns dict with or, lo, hi, strata_used."""
    R = S = 0.0
    sPR = sPSQR = sQS = 0.0
    used = 0
    for a, b, c, d in strata:
        n = a + b + c + d
        if n < 2:
            continue
        used += 1
        r = a * d / n
        s = b * c / n
        p = (a + d) / n
        q = (b + c) / n
        R += r
        S += s
        sPR += p * r
        sPSQR += p * s + q * r
        sQS += q * s
    if R <= 0 or S <= 0:
        return {"or": None, "lo": None, "hi": None, "strata_used": used}
    orv = R / S
    var = sPR / (2 * R * R) + sPSQR / (2 * R * S) + sQS / (2 * S * S)
    se = math.sqrt(var)
    return {"or": orv, "lo": orv * math.exp(-z * se), "hi": orv * math.exp(z * se),
            "strata_used": used}


def auc(pos, neg):
    """Probability that a random positive scores above a random negative
    (ties count half). None if either side is empty."""
    if not pos or not neg:
        return None
    neg_sorted = sorted(neg)
    import bisect
    total = 0.0
    for x in pos:
        lo = bisect.bisect_left(neg_sorted, x)
        hi = bisect.bisect_right(neg_sorted, x)
        total += lo + 0.5 * (hi - lo)
    return total / (len(pos) * len(neg))
