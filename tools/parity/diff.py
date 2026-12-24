#!/usr/bin/env python3
"""Compare Go hub and Rust hub JSONL event logs (stdlib only; run with python3 -I).

Key: (host, cat, sev, fields.state or "") per 10-minute bucket.
Per key+bucket compares distinct event count and sum of `count`.
A row that is one-sided or out of --tol is re-tested with the adjacent buckets
pooled, (b-1,b) and (b,b+1); it is reported only if both pooled tests also fail
(absorbs bucket-edge jitter).
Events whose `last` is past --until or within --settle minutes of now are
excluded as unsettled.

Growth comparison (long-running folds): every fold update is its own JSONL
line, written only on push (up to about 30 s apart). `last` is the journald
time of the newest folded entry, not the write time, so a side's snapshot at
a boundary T lags by an unknown amount. The interval absorbs that lag: per id
and boundary T, c_a(T) = count of the last line with last <= T (for since:
last < since; 0 if none) and c_b(T) = count of the first line after T
(c_b = c_a if there is none). The until boundary is min(until, now - settle).
Growth of an id lies in [lo, hi] = [c_a(until) - c_b(since),
c_b(until) - c_a(since)], clamped at 0. lo and hi are summed per
(host, cat, sev, state) on each side. A key mismatches only when the two
intervals do not overlap after each is widened by
tol = max(--growth-tol * max(hi_go, hi_rs), GROWTH_ABS_TOL); a key present on
one side only compares against [0, 0]. This covers folds whose `ts` predates
--since, which the bucket comparison excludes as `window`/`unsettled`.

Message join: events are joined on (host, cat, ts) where ts is the journald
timestamp of the first entry; for each pair the first line per id is compared
on `msg` and `fields` (keys only Rust has are dropped). Only a count and a
capped sample (host, cat, first differing field name) are printed.

Exit 0 = parity, 1 = mismatches in any comparison, 2 = vacuous/unreliable
input or error.
"""
import argparse
import datetime
import glob
import json
import os
import sys
import time

BUCKET_MS = 600_000
MAX_MALFORMED = 0.01
GROWTH_ABS_TOL = 2
SAMPLE = 5


def parse_iso(s):
    dt = datetime.datetime.fromisoformat(s)
    if dt.tzinfo is None:
        raise ValueError("timestamp needs an offset: " + s)
    return int(dt.timestamp() * 1000)


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def valid(e):
    if not isinstance(e, dict):
        return False
    if not (isinstance(e.get("id"), str) and e["id"]):
        return False
    if not (_int(e.get("ts")) and _int(e.get("count")) and _int(e.get("last"))):
        return False
    return e.get("fields") is None or isinstance(e["fields"], dict)


def _excluded(e, fields):
    if e.get("cat") == "SYS" and e["id"].startswith("hub-start-"):
        return "hub_start"
    if e.get("cat") == "ALERT" and str(fields.get("alert", "")).endswith("/stale"):
        return "stale"
    return None


def _gkey(e, fields):
    return (e.get("host", ""), e.get("cat", ""), e.get("sev", ""),
            fields.get("state") or "")


def load(directory, since, until, settle_ms, now_ms):
    """Stream the day files once.

    Returns (buckets, growth, first, stats):
    buckets = {(host,cat,sev,state,bucket): [n, sum_count]} from the last line per id;
    growth = {(host,cat,sev,state): [lo, hi] summed per-id growth bounds over [since, until]};
    first = {(host,cat,ts): [(msg, fields), ...]} from the first line per id, ts in window.
    Memory per id is O(1): the last line, four count snapshots and, for in-window
    ids, the first line's msg/fields.
    """
    st = dict(files=0, lines=0, kept=0, malformed=0, hub_start=0,
              stale=0, window=0, unsettled=0)
    by_id = {}
    snap = {}    # id -> [key, ca_since, cb_since, ca_until, cb_until] (None = unset)
    first = {}   # id -> (host, cat, ts, msg, fields), first line seen
    # growth snapshot upper bound: lines newer than now - settle may still be
    # held in an agent outbox on one side, so they are not compared yet
    top = min(until, now_ms - settle_ms)
    for path in sorted(glob.glob(os.path.join(directory, "events-*.jsonl"))):
        st["files"] += 1
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                st["lines"] += 1
                try:
                    e = json.loads(line)
                except ValueError:
                    e = None
                if not valid(e):
                    st["malformed"] += 1
                    continue
                i = e["id"]
                by_id[i] = e  # last line wins
                fields = e.get("fields") or {}
                if _excluded(e, fields):
                    continue
                sn = snap.get(i)
                if sn is None:
                    sn = snap[i] = [None, None, None, None, None]
                sn[0] = _gkey(e, fields)
                c = e["count"]
                if e["last"] < since:
                    sn[1] = c
                elif sn[2] is None:
                    sn[2] = c
                if e["last"] <= top:
                    sn[3] = c
                elif sn[4] is None:
                    sn[4] = c
                if i not in first and since <= e["ts"] <= until:
                    first[i] = (e.get("host", ""), e.get("cat", ""), e["ts"],
                                e.get("msg", ""), fields)
    out = {}
    for e in by_id.values():
        fields = e.get("fields") or {}
        why = _excluded(e, fields)
        if why:
            st[why] += 1
            continue
        ts = e["ts"]
        if not (since <= ts <= until):
            st["window"] += 1
            continue
        if e["last"] > until or e["last"] > now_ms - settle_ms:
            st["unsettled"] += 1
            continue
        st["kept"] += 1
        key = _gkey(e, fields) + (ts // BUCKET_MS,)
        slot = out.setdefault(key, [0, 0])
        slot[0] += 1
        slot[1] += e["count"]
    growth = {}
    for key, a_s, b_s, a_u, b_u in snap.values():
        a_s = 0 if a_s is None else a_s
        b_s = a_s if b_s is None else b_s
        a_u = 0 if a_u is None else a_u
        b_u = a_u if b_u is None else b_u
        hi = max(0, b_u - a_s)
        lo = min(max(0, a_u - b_s), hi)
        if hi:
            slot = growth.setdefault(key, [0, 0])
            slot[0] += lo
            slot[1] += hi
    joined = {}
    for host, cat, ts, msg, fields in first.values():
        joined.setdefault((host, cat, ts), []).append((msg, fields))
    st["growth_keys"] = len(growth)
    st["growth_lo"] = sum(v[0] for v in growth.values())
    st["growth_hi"] = sum(v[1] for v in growth.values())
    return out, growth, joined, st


def _pool(side, key, buckets):
    n = c = 0
    for b in buckets:
        v = side.get(key[:4] + (b,))
        if v:
            n += v[0]
            c += v[1]
    return n, c


def _differs(g, r, tol):
    if (g[0] == 0) != (r[0] == 0):
        return True
    return abs(g[0] - r[0]) > tol or abs(g[1] - r[1]) > tol


def compare(go, rs, tol):
    rows = []
    for key in sorted(set(go) | set(rs)):
        g = _pool(go, key, [key[4]])
        r = _pool(rs, key, [key[4]])
        if not _differs(g, r, tol):
            continue
        b = key[4]
        if all(_differs(_pool(go, key, w), _pool(rs, key, w), tol)
               for w in ([b - 1, b], [b, b + 1])):
            rows.append((key, g, r))
    return rows


def _growth_ok(g, r, rel):
    """g, r = (lo, hi); ok when the intervals overlap after widening by tol."""
    tol = max(rel * max(g[1], r[1]), GROWTH_ABS_TOL)
    return g[0] - tol <= r[1] + tol and r[0] - tol <= g[1] + tol


def compare_growth(go, rs, rel):
    rows = []
    for key in sorted(set(go) | set(rs)):
        g, r = tuple(go.get(key, (0, 0))), tuple(rs.get(key, (0, 0)))
        if not _growth_ok(g, r, rel):
            rows.append((key, g, r))
    return rows


def _canon(pair):
    return json.dumps(pair, sort_keys=True)


def _first_diff(g, r):
    """Name of the first differing field of a joined pair, or None."""
    gmsg, gf = g
    rmsg, rf = r
    if gmsg != rmsg:
        return "msg"
    rf = {k: v for k, v in rf.items() if k in gf}  # drop keys only Rust has
    for k in sorted(gf):
        if gf.get(k) != rf.get(k):
            return "fields." + k
    return None


def compare_msgs(go, rs):
    """Join on (host, cat, ts); return (pairs, mismatch rows, extras).

    extras = events beyond the shorter side's count for a joined key; they are
    only noted, never a failure."""
    pairs = 0
    extras = 0
    rows = []
    for key in sorted(set(go) & set(rs)):
        gl = sorted(go[key], key=_canon)
        rl = sorted(rs[key], key=_canon)
        extras += abs(len(gl) - len(rl))
        for g, r in zip(gl, rl):
            pairs += 1
            name = _first_diff(g, r)
            if name:
                rows.append((key[0], key[1], name))
    return pairs, rows, extras


def totals(name, st):
    return ("%s: files=%d lines=%d kept=%d excluded[hub-start=%d stale=%d "
            "window=%d unsettled=%d malformed=%d]" % (
                name, st["files"], st["lines"], st["kept"], st["hub_start"],
                st["stale"], st["window"], st["unsettled"], st["malformed"]))


def growth_totals(name, st):
    return "growth %s: keys=%d total=%d..%d" % (
        name, st["growth_keys"], st["growth_lo"], st["growth_hi"])


def run(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--go", required=True)
    ap.add_argument("--rs", required=True)
    ap.add_argument("--since", required=True)
    ap.add_argument("--until", required=True)
    ap.add_argument("--tol", type=int, default=1)
    ap.add_argument("--settle", type=float, default=10, help="minutes (default 10)")
    ap.add_argument("--growth-tol", type=float, default=0.02,
                    help="relative tolerance for fold growth (default 0.02)")
    a = ap.parse_args(argv)
    try:
        since, until = parse_iso(a.since), parse_iso(a.until)
    except ValueError as err:
        print("error:", err, file=sys.stderr)
        return 2
    now_ms = int(time.time() * 1000)
    settle_ms = int(a.settle * 60_000)
    go, ggrow, gjoin, gs = load(os.path.expanduser(a.go), since, until, settle_ms, now_ms)
    rs, rgrow, rjoin, rst = load(os.path.expanduser(a.rs), since, until, settle_ms, now_ms)
    print(totals("go", gs))
    print(totals("rs", rst))
    print(growth_totals("go", gs))
    print(growth_totals("rs", rst))
    bad = []
    for name, st in (("go", gs), ("rs", rst)):
        if st["files"] == 0:
            bad.append("%s: no events-*.jsonl files" % name)
        elif st["kept"] == 0 and st["growth_lo"] == 0:
            bad.append("%s: zero in-window events and zero provable growth after filtering" % name)
        if st["lines"] and st["malformed"] / st["lines"] > MAX_MALFORMED:
            bad.append("%s: malformed share over 1%%" % name)
    if bad:
        for b in bad:
            print("error:", b, file=sys.stderr)
        return 2
    rc = 0
    rows = compare(go, rs, a.tol)
    if not rows:
        print("parity: 0 mismatches")
    else:
        rc = 1
        print("%d mismatch rows (tol=%d)" % (len(rows), a.tol))
        print("%-40s %-20s %-9s %-9s" % ("key", "bucket(UTC)", "go n/sum", "rs n/sum"))
        for (host, cat, sev, state, b), g, r in rows:
            when = datetime.datetime.fromtimestamp(
                b * BUCKET_MS / 1000, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
            name = " ".join(x for x in (host, cat, sev, state) if x)
            print("%-40s %-20s %-9s %-9s" % (name, when, "%d/%d" % g, "%d/%d" % r))
    grows = compare_growth(ggrow, rgrow, a.growth_tol)
    if not grows:
        print("growth parity: 0 mismatches")
    else:
        rc = 1
        print("%d growth mismatch keys (growth-tol=%g)" % (len(grows), a.growth_tol))
        print("%-40s %-14s %-14s" % ("key", "go lo..hi", "rs lo..hi"))
        for (host, cat, sev, state), g, r in grows:
            name = " ".join(x for x in (host, cat, sev, state) if x)
            print("%-40s %-14s %-14s" % (name, "%d..%d" % g, "%d..%d" % r))
    pairs, mrows, extras = compare_msgs(gjoin, rjoin)
    print("msg join: pairs=%d mismatches=%d extras=%d" % (pairs, len(mrows), extras))
    if mrows:
        rc = 1
        for host, cat, name in mrows[:SAMPLE]:
            print("  %s %s %s" % (host, cat, name))
    return rc


def main(argv=None):
    try:
        return run(argv)
    except SystemExit:
        raise
    except Exception as err:  # noqa: BLE001
        print("error: %s: %s" % (type(err).__name__, err), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
