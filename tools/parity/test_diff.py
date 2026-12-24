import contextlib
import datetime
import io
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops script dir
import diff  # noqa: E402

T0 = 1_763_000_000_000  # fixed ms timestamp
SINCE = "2025-11-12T00:00:00+00:00"
UNTIL = "2025-11-14T00:00:00+00:00"


def ev(i, ts=T0, host="host-b", cat="NFS", sev="crit", state="down", count=1, **kw):
    d = {"id": i, "ts": ts, "last": ts, "count": count, "host": host,
         "cat": cat, "sev": sev, "msg": "m", "fields": {}}
    if state:
        d["fields"]["state"] = state
    d.update(kw)
    return d


class Base(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.addCleanup(self._t.cleanup)
        self.go = os.path.join(self._t.name, "go")
        self.rs = os.path.join(self._t.name, "rs")
        os.mkdir(self.go)
        os.mkdir(self.rs)

    def write(self, d, events, name="events-2025-11-13.jsonl"):
        with open(os.path.join(d, name), "a") as f:
            for e in events:
                f.write(json.dumps(e) + "\n")

    def run_diff(self, *extra):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = diff.main(["--go", self.go, "--rs", self.rs,
                            "--since", SINCE, "--until", UNTIL, *extra])
        return rc, out.getvalue()


class Case(Base):
    def test_identical_dirs_pass(self):
        evs = [ev("a"), ev("b", cat="SSH", sev="warn", state="")]
        self.write(self.go, evs)
        self.write(self.rs, evs)
        rc, out = self.run_diff()
        self.assertEqual(rc, 0, out)

    def test_off_by_one_count_within_tolerance_passes(self):
        self.write(self.go, [ev("a", count=5)])
        self.write(self.rs, [ev("a", count=6)])
        rc, out = self.run_diff("--growth-tol", "0.2")  # growth 5 vs 6 is 17 %
        self.assertEqual(rc, 0, out)
        rc, out = self.run_diff("--tol", "0")
        self.assertEqual(rc, 1, out)

    def test_missing_event_fails(self):
        self.write(self.go, [ev("a", host="host-a", cat="SSH", sev="info", state=""), ev("b")])
        self.write(self.rs, [ev("a", host="host-a", cat="SSH", sev="info", state="")])
        rc, out = self.run_diff()
        self.assertEqual(rc, 1)
        self.assertIn("host-b NFS crit down", out)

    def test_last_line_per_id_wins(self):
        self.write(self.go, [ev("a", count=1), ev("a", count=9)])
        self.write(self.rs, [ev("a", count=9)])
        rc, out = self.run_diff("--tol", "0")
        self.assertEqual(rc, 0, out)

    def base(self):
        for d in (self.go, self.rs):
            self.write(d, [ev("base", host="host-a", cat="SSH", sev="info", state="")])

    def test_hub_start_and_stale_ignored(self):
        self.base()
        ctl = [
            ev("hub-start-1", cat="SYS", sev="info", state=""),
            ev("s1", cat="ALERT", sev="warn", state="", fields={"alert": "host-b/stale"}),
            ev("s2", cat="ALERT", sev="warn", state="", fields={"alert": "host-a/stale"}),
            ev("old", ts=T0 - 10 * 86400_000),
            ev("future", ts=T0 + 10 * 86400_000),
        ]
        self.write(self.go, ctl)
        rc, out = self.run_diff("--tol", "0")
        self.assertEqual(rc, 0, out)

    def test_control_events_are_not_ignored(self):
        self.base()
        ctl = [
            ev("x1", cat="ALERT", sev="warn", state="", fields={"alert": "h/down"}),
            ev("boot-1", cat="SYS", sev="info", state=""),
        ]
        self.write(self.go, ctl)
        rc, out = self.run_diff("--tol", "0")
        self.assertEqual(rc, 1, out)
        self.write(self.rs, ctl)
        rc, out = self.run_diff("--tol", "0")
        self.assertEqual(rc, 0, out)

    def test_nonexistent_dir_is_exit_2(self):
        self.write(self.go, [ev("a")])
        self.rs = os.path.join(self._t.name, "nope")
        self.assertEqual(self.run_diff()[0], 2)

    def test_empty_dir_is_exit_2(self):
        self.write(self.go, [ev("a")])
        self.assertEqual(self.run_diff()[0], 2)

    def test_wrong_file_names_is_exit_2(self):
        self.write(self.go, [ev("a")])
        self.write(self.rs, [ev("a")], name="other.jsonl")
        self.assertEqual(self.run_diff()[0], 2)

    def test_empty_window_is_exit_2(self):
        self.write(self.go, [ev("a")])
        self.write(self.rs, [ev("a")])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = diff.main(["--go", self.go, "--rs", self.rs,
                            "--since", "2024-01-01T00:00:00+00:00",
                            "--until", "2024-01-02T00:00:00+00:00"])
        self.assertEqual(rc, 2)

    def test_totals_always_printed(self):
        self.base()
        rc, out = self.run_diff()
        self.assertIn("go: files=1 lines=1 kept=1", out)
        self.assertIn("rs: files=1", out)

    def test_bucket_edge_straddle_passes(self):
        edge = (T0 // 600_000 + 1) * 600_000
        self.base()
        self.write(self.go, [ev("e", ts=edge - 100)])
        self.write(self.rs, [ev("e", ts=edge + 100)])
        rc, out = self.run_diff("--tol", "0")
        self.assertEqual(rc, 0, out)

    def test_unsettled_excluded(self):
        self.base()
        now = int(time.time() * 1000)
        until = datetime.datetime.fromtimestamp(
            now / 1000 + 3600, datetime.timezone.utc).isoformat()
        self.write(self.go, [ev("r", ts=now - 60_000)])  # last 1 min ago
        def go(*extra):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = diff.main(["--go", self.go, "--rs", self.rs, "--since", SINCE,
                                "--until", until, "--tol", "0", *extra])
            return rc, out.getvalue()
        rc, out = go()
        self.assertEqual(rc, 0, out)
        self.assertIn("unsettled=1", out)
        self.assertEqual(go("--settle", "0")[0], 1)

    def test_last_after_until_excluded(self):
        self.base()
        self.write(self.go, [ev("l", last=T0 + 10 * 86400_000)])
        rc, out = self.run_diff("--tol", "0")
        self.assertEqual(rc, 0, out)
        self.assertIn("unsettled=1", out)

    def test_malformed_over_1pct_is_exit_2(self):
        self.base()
        self.write(self.go, [ev("a", count="x")])  # invalid count type
        rc, out = self.run_diff()
        self.assertEqual(rc, 2)
        self.assertIn("malformed=1", out)

    def test_malformed_under_1pct_skipped(self):
        for d in (self.go, self.rs):
            self.write(d, [ev("g%d" % i, ts=T0 + i * 700_000) for i in range(150)])
        with open(os.path.join(self.go, "events-2025-11-13.jsonl"), "a") as f:
            f.write("not json\n")
        rc, out = self.run_diff()
        self.assertEqual(rc, 0, out)
        self.assertIn("malformed=1", out)

    def test_unexpected_exception_is_exit_2(self):
        self.base()
        orig = diff.compare
        diff.compare = lambda *a: 1 / 0
        self.addCleanup(setattr, diff, "compare", orig)
        self.assertEqual(self.run_diff()[0], 2)



SINCE_MS = diff.parse_iso(SINCE)
UNTIL_MS = diff.parse_iso(UNTIL)
H = 3_600_000


def fold(i, ts, points, **kw):
    """Lines of one long-running fold: points = [(last, count), ...]."""
    return [ev(i, ts=ts, last=last, count=c, **kw) for last, c in points]


class Growth(Base):
    AUDIT = dict(host="host-b", cat="AUDIT", sev="warn", state="")

    def go_fold(self, grown=500, after=True):
        # opened 5 h before --since; tight brackets around both boundaries
        pts = [(SINCE_MS - H, 1000), (SINCE_MS + 1, 1000), (T0, 1000 + grown)]
        if after:
            pts.append((UNTIL_MS + H, 1000 + grown))
        self.write(self.go, fold("g1", SINCE_MS - 5 * H, pts, **self.AUDIT))

    def rs_fold(self, grown=500):
        # Rust started later: different id and ts, same growth over the window
        self.write(self.rs, fold("r1", SINCE_MS - 600_000, [
            (SINCE_MS - 60_000, 10), (SINCE_MS + 1, 10), (T0 - H, 200),
            (T0, 10 + grown)], **self.AUDIT))

    def test_long_running_fold_with_matching_growth_passes(self):
        self.go_fold()
        self.rs_fold()
        rc, out = self.run_diff()
        self.assertEqual(rc, 0, out)
        self.assertIn("window=1", out)  # invisible to the bucket comparison
        self.assertIn("growth go: keys=1 total=500..500", out)
        self.assertIn("growth rs: keys=1 total=500..500", out)
        self.assertIn("growth parity: 0 mismatches", out)

    def test_growth_off_by_ten_percent_fails(self):
        self.go_fold(500)
        self.rs_fold(450)
        rc, out = self.run_diff()
        self.assertEqual(rc, 1, out)
        self.assertIn("1 growth mismatch keys", out)
        self.assertIn("host-b AUDIT warn", out)

    def test_growth_within_relative_tolerance_passes(self):
        self.go_fold(500)
        self.rs_fold(495)  # 1 %
        rc, out = self.run_diff()
        self.assertEqual(rc, 0, out)

    def test_one_sided_growth_key_fails(self):
        self.go_fold()
        self.rs_fold()
        self.write(self.go, fold("g2", SINCE_MS - H, [(SINCE_MS - 1, 1), (SINCE_MS + 1, 1),
                                                      (T0, 51)],
                                 host="host-a", cat="SSH", sev="info", state=""))
        rc, out = self.run_diff()  # growth 50 vs nothing
        self.assertEqual(rc, 1, out)
        self.assertIn("host-a SSH info", out)

    def test_one_sided_growth_zero_to_one_passes(self):
        self.go_fold()
        self.rs_fold()
        self.write(self.go, fold("g2", SINCE_MS - H, [(SINCE_MS - 1, 1), (T0, 2)],
                                 host="host-a", cat="SSH", sev="info", state=""))
        rc, out = self.run_diff()  # growth [0, 1] vs [0, 0]
        self.assertEqual(rc, 0, out)
        self.assertIn("growth parity: 0 mismatches", out)

    def test_burst_between_snapshots_on_one_side_passes(self):
        self.go_fold()
        self.rs_fold()
        key = dict(host="host-a", cat="SSH", sev="info", state="")
        # Go wrote a line right at the boundaries; Rust's nearest lines are far away
        # and the 40-count burst landed in between its pre- and post-boundary lines
        self.write(self.go, fold("g2", SINCE_MS - H, [
            (SINCE_MS - 1, 100), (SINCE_MS + 1, 100), (UNTIL_MS - 1, 140),
            (UNTIL_MS + 1, 140)], **key))
        self.write(self.rs, fold("r2", SINCE_MS - H, [
            (SINCE_MS - 1, 100), (SINCE_MS + 5 * H, 120), (UNTIL_MS - 5 * H, 120),
            (UNTIL_MS + 5 * H, 140)], **key))
        # go [40, 40]; rs [0, 40]: overlap. A strict snapshot compare would see 40 vs 20.
        rc, out = self.run_diff()
        self.assertEqual(rc, 0, out)

    def test_thirty_percent_growth_difference_with_tight_brackets_fails(self):
        self.go_fold()
        self.rs_fold()
        key = dict(host="host-a", cat="SSH", sev="info", state="")
        self.write(self.go, fold("g2", SINCE_MS - H, [
            (SINCE_MS - 1, 100), (SINCE_MS + 1, 100), (UNTIL_MS - 1, 200),
            (UNTIL_MS + 1, 200)], **key))
        self.write(self.rs, fold("r2", SINCE_MS - H, [
            (SINCE_MS - 1, 100), (SINCE_MS + 1, 100), (UNTIL_MS - 1, 170),
            (UNTIL_MS + 1, 170)], **key))
        rc, out = self.run_diff()  # [100, 100] vs [70, 70]
        self.assertEqual(rc, 1, out)
        self.assertIn("host-a SSH info", out)
        self.assertIn("100..100", out)

    def test_small_growth_uses_absolute_tolerance(self):
        self.go_fold()
        self.rs_fold()
        small = dict(host="host-a", cat="SSH", sev="info", state="")
        self.write(self.go, fold("g2", SINCE_MS - H, [(SINCE_MS - 1, 1), (SINCE_MS + 1, 1),
                                                      (T0, 4)], **small))
        self.write(self.rs, fold("r2", SINCE_MS - H, [(SINCE_MS - 1, 1), (SINCE_MS + 1, 1),
                                                      (T0, 2)], **small))
        rc, out = self.run_diff()  # 3 vs 1: |diff| = 2
        self.assertEqual(rc, 0, out)
        self.write(self.go, fold("g2", SINCE_MS - H, [(T0 + 1, 8)], **small))  # now 7 vs 1
        rc, out = self.run_diff()
        self.assertEqual(rc, 1, out)

    def test_growth_bounds_lines_newer_than_settle(self):
        self.go_fold(after=False)
        self.rs_fold()
        now = int(time.time() * 1000)
        until = datetime.datetime.fromtimestamp(
            now / 1000 + 3600, datetime.timezone.utc).isoformat()
        self.write(self.go, fold("g1", SINCE_MS - 5 * H, [(now - 60_000, 99999)], **self.AUDIT))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = diff.main(["--go", self.go, "--rs", self.rs, "--since", SINCE,
                            "--until", until])
        self.assertEqual(rc, 0, out.getvalue())
        # the unsettled line only raises hi, lo still comes from the settled line
        self.assertIn("growth go: keys=1 total=500..98999", out.getvalue())


class MsgJoin(Base):
    def pair(self, go_msg="Accepted publickey", rs_msg=None, go_f=None, rs_f=None, i="a"):
        g = ev(i, cat="SSH", sev="info", state="", msg=go_msg,
               fields=dict(go_f or {"user": "alice", "ip": "192.0.2.1"}))
        r = ev(i, cat="SSH", sev="info", state="", msg=rs_msg or go_msg,
               fields=dict(rs_f or {"user": "alice", "ip": "192.0.2.1"}))
        self.write(self.go, [g])
        self.write(self.rs, [r])

    def test_equal_pairs_pass(self):
        self.pair()
        rc, out = self.run_diff()
        self.assertEqual(rc, 0, out)
        self.assertIn("msg join: pairs=1 mismatches=0", out)

    def test_msg_difference_fails_without_printing_text(self):
        self.pair(go_msg="secret-go-text", rs_msg="secret-rs-text")
        rc, out = self.run_diff()
        self.assertEqual(rc, 1, out)
        self.assertIn("msg join: pairs=1 mismatches=1", out)
        self.assertIn("host-b SSH msg", out)
        self.assertNotIn("secret", out)

    def test_field_difference_names_field(self):
        self.pair(rs_f={"user": "bob", "ip": "192.0.2.1"})
        rc, out = self.run_diff()
        self.assertEqual(rc, 1, out)
        self.assertIn("host-b SSH fields.user", out)
        self.assertNotIn("bob", out)

    def test_rust_only_field_ignored_but_go_only_field_fails(self):
        self.pair(rs_f={"user": "alice", "ip": "192.0.2.1", "extra": "x"})
        self.assertEqual(self.run_diff()[0], 0)
        self.write(self.go, [ev("b", ts=T0 + 5, cat="AUTH", sev="warn", state="",
                                fields={"user": "alice"})])
        self.write(self.rs, [ev("b", ts=T0 + 5, cat="AUTH", sev="warn", state="")])
        rc, out = self.run_diff()
        self.assertEqual(rc, 1, out)
        self.assertIn("host-b AUTH fields.user", out)

    def test_first_line_per_id_is_compared(self):
        self.pair()
        # later fold updates carry the newest entry's msg; timing may differ per side
        self.write(self.go, [ev("a", cat="SSH", sev="info", state="", msg="later",
                                last=T0 + 1000, count=2,
                                fields={"user": "alice", "ip": "192.0.2.1"})])
        rc, out = self.run_diff("--growth-tol", "1")
        self.assertIn("mismatches=0", out.splitlines()[-1], out)

    def test_sample_capped_at_five(self):
        for k in range(8):
            self.pair(go_msg="g%d" % k, rs_msg="r%d" % k, i="x%d" % k)
        rc, out = self.run_diff()
        self.assertEqual(rc, 1, out)
        self.assertIn("mismatches=8", out)
        self.assertEqual(out.count("host-b SSH msg"), 5)

    def test_extra_events_with_same_key_noted_not_failed(self):
        self.pair()
        self.write(self.go, [ev("a2", cat="SSH", sev="info", state="", msg="Accepted publickey",
                                fields={"user": "alice", "ip": "192.0.2.1"})])
        rc, out = self.run_diff("--growth-tol", "1")
        self.assertIn("msg join: pairs=1 mismatches=0 extras=1", out)
        self.assertEqual(rc, 0, out)

    def test_unmatched_ts_not_joined(self):
        self.write(self.go, [ev("a", cat="KERNEL", sev="warn", state="", msg="x")])
        self.write(self.rs, [ev("a", ts=T0 + 1, cat="KERNEL", sev="warn", state="", msg="y")])
        rc, out = self.run_diff()
        self.assertEqual(rc, 0, out)
        self.assertIn("msg join: pairs=0", out)


if __name__ == "__main__":
    unittest.main()
