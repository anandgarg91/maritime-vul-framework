"""Descriptive record rates and chronological split rank screening."""
from statistics import median, NormalDist
from math import sqrt, ceil
from bisect import bisect_left


def rate(k, n, level):
    if not n:
        return None
    p = k / n
    z = NormalDist().inv_cdf((1 + level) / 2)
    center = p + z*z/(2*n)
    span = z * sqrt(p*(1-p)/n + z*z/(4*n*n))
    bounds = [(center + sign*span)/(1 + z*z/n) for sign in (-1, 1)]
    return dict(count=k, denominator=n, estimate=p, level=level,
                wilson=[max(0, bounds[0]), min(1, bounds[1])])


def screen(rows, alpha):
    """Fit centre on first third. Calibrate on second. Score last only."""
    m = len(rows)//3
    rank = ceil((m+1)*(1-alpha))
    info = dict(feature="text_record_bytes", fit=m, calibration=m, test=len(rows)-2*m,
                alpha=alpha, threshold=None, flagged=None)
    if not m or rank > m:
        return dict(info, status="insufficient calibration records")
    center = median(r["bytes"] for r in rows[:m])
    scores = sorted(abs(r["bytes"]-center) for r in rows[m:2*m])
    cutoff = scores[rank-1]
    count = 0
    for i,r in enumerate(rows):
        r["split"] = "fit" if i<m else "calibration" if i<2*m else "test"
        if i<2*m:
            continue
        score = abs(r["bytes"]-center)
        tail = (1+m-bisect_left(scores,score))/(m+1)
        r.update(deviation=score, tail_p=tail, empirical_percentile=1-tail,
                 size_flag=score>cutoff)
        count += int(score>cutoff)
    return dict(info,status="scored", median_bytes=center, threshold=cutoff, flagged=count)
