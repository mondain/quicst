#!/usr/bin/env python3
"""Performance gate for tools/perf-ab.sh.

Reads lines `measure old|new value higher|lower` on stdin (the last word says which direction is
better). A measure fails if the new median is more than 5% worse than the old one and the two sets
of runs do not overlap. Exits 1 if any measure fails.

  tools/perf-gate.py --self-test
"""
import sys
from statistics import median

LIMIT = 0.05


def verdict(old, new, higher_is_better):
    """True if the new runs pass against the old ones."""
    if not old or not new:
        return False
    o, n = median(old), median(new)
    if higher_is_better:
        worse = n < o * (1 - LIMIT)
        apart = max(new) < min(old)
    else:
        worse = n > o * (1 + LIMIT)
        apart = min(new) > max(old)
    return not (worse and apart)


def self_test():
    assert verdict([100, 101, 102], [100, 101, 103], False), "same"
    assert not verdict([100, 101, 102], [110, 111, 112], False), "10% worse, no overlap"
    assert verdict([100, 101, 120], [110, 111, 112], False), "worse median, ranges overlap"
    assert verdict([100, 101, 102], [103, 104, 104.5], False), "no overlap, under 5%"
    assert not verdict([900, 910, 920], [800, 810, 820], True), "throughput drop"
    assert verdict([900, 910, 920], [1000, 1010, 1020], True), "faster"
    assert not verdict([], [1], False), "missing data fails"
    print("self-test ok")


def main():
    runs, direction = {}, {}
    for line in sys.stdin:
        name, side, value, better = line.split()
        runs.setdefault(name, {"old": [], "new": []})[side].append(float(value))
        direction[name] = better == "higher"
    if not runs:
        print("no measurements", file=sys.stderr)
        return 1
    failed = False
    print(f"{'measure':<22} {'old median':>12} {'new median':>12} {'change':>8}  result")
    for name, sides in runs.items():
        old, new = sides["old"], sides["new"]
        ok = verdict(old, new, direction[name])
        failed |= not ok
        if old and new:
            o, n = median(old), median(new)
            row = f"{o:>12.3f} {n:>12.3f} {(n - o) / o * 100 if o else 0:>+7.1f}%"
        else:
            row = f"{'-':>12} {'-':>12} {'-':>8}"
        print(f"{name:<22} {row}  {'PASS' if ok else 'FAIL'}")
    return 1 if failed else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    else:
        sys.exit(main())
