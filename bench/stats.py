#!/usr/bin/env python3
"""Read numbers (one per line, milliseconds unless --us) on stdin; print summary.
usage: stats.py [--us] [--skip N] [--label L] [--tsv]"""
import sys, argparse, statistics
ap = argparse.ArgumentParser()
ap.add_argument('--us', action='store_true', help='input is microseconds, output milliseconds')
ap.add_argument('--skip', type=int, default=0, help='discard first N samples (warm-up)')
ap.add_argument('--label', default='')
a = ap.parse_args()
xs = [float(l) for l in sys.stdin if l.strip()]
xs = xs[a.skip:]
if a.us: xs = [x / 1000.0 for x in xs]
if not xs:
    print(f'{a.label}\tn=0'); sys.exit(0)
xs.sort()
def pct(p):
    k = (len(xs) - 1) * p
    f = int(k); c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)
print(f'{a.label}\tn={len(xs)}\tmedian_ms={pct(.5):.3f}\tp95_ms={pct(.95):.3f}\tp99_ms={pct(.99):.3f}\tmean_ms={statistics.fmean(xs):.3f}\tmin_ms={xs[0]:.3f}\tmax_ms={xs[-1]:.3f}')
