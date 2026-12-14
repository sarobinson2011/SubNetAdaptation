"""Synthetic black-box checks. Run with python3 -IB test_policy.py."""

import json
from pathlib import Path
import select
import subprocess
import sys
import unittest


COMMAND = [sys.executable, "-IB", str(Path(__file__).with_name("policy.py"))]
MS = 1_000_000
EMPTY_CHOICE = {"budget": "ABSTAIN", "recovery_ns": None}


def line(value):
    return (json.dumps(value, separators=(",", ":"), sort_keys=True) + "\n").encode()


def request(mode="forecast", gaps=(), gap=2 * MS, **changes):
    data = {
        "mode": mode, "gaps_ns": list(gaps), "established_gap_ns": gap,
        "service_ns": [4 * MS, 6 * MS, 8 * MS],
        "tie_margin_ns": 2 * MS, "change_threshold_ns": 3 * MS,
        "pause_upper_ns": 12 * MS,
        "workloads": [{"jobs": 120, "charges_ns": [0, 60 * MS, 96 * MS]}],
    }
    data.update(changes)
    return data


def job(*charges):
    return {"jobs": 120, "charges_ns": list(charges)}


def invoke(payload):
    return subprocess.run(COMMAND, input=payload, capture_output=True, timeout=10, env={})


class PolicyTest(unittest.TestCase):
    def query(self, *messages):
        result = invoke(b"".join(map(line, messages)))
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [json.loads(raw) for raw in result.stdout.splitlines()]
        self.assertEqual(len(rows), len(messages))
        self.assertEqual(result.stdout, b"".join(map(line, rows)))
        for msg, row in zip(messages, rows):
            self.assertEqual(set(row), {"action", "choices", "gap_ns", "interval_ns"})
            self.assertEqual(len(row["choices"]), len(msg["workloads"]))
            for item in row["choices"]:
                self.assertEqual(set(item), {"budget", "recovery_ns"})
        return rows

    def test_streaming_flush_and_eof(self):
        with subprocess.Popen(COMMAND, env={}, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as child:
            try:
                for msg in (request(), request("track", [8 * MS] * 5), request()):
                    child.stdin.write(line(msg))
                    child.stdin.flush()
                    self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                    self.assertEqual(child.stdout.readline(), line(self.query(msg)[0]))
                child.stdin.close()
                self.assertEqual(child.wait(timeout=5), 0)
                self.assertEqual(child.stdout.read(), b"")
            finally:
                if child.poll() is None:
                    child.kill()

    def test_forecast_charge_once_strict_margin_and_exact_ties(self):
        # At 2 ms the gap in uncharged recoveries between 2 and 3 is 40 ms.
        rows = [job(0, c, 96 * MS) for c in (60 * MS, 42 * MS, 42 * MS + 1, 40 * MS)]
        low, high, tie = self.query(
            request(workloads=rows),
            request(gap=8 * MS, workloads=[rows[0], job(0, 60 * MS, 180 * MS)]),
            request(workloads=[rows[-1]], tie_margin_ns=0))
        self.assertEqual(low, {
            "action": "forecast", "gap_ns": 2 * MS, "interval_ns": None,
            "choices": [{"budget": b, "recovery_ns": [358 * MS, 318 * MS, 298 * MS]}
                        for b in (2, "ABSTAIN", 2, "ABSTAIN")],
        })
        self.assertEqual(high["choices"], [
            {"budget": b, "recovery_ns": [712 * MS, 552 * MS, 472 * MS]}
            for b in (4, 3)])
        self.assertEqual(tie["choices"][0]["budget"], "ABSTAIN")

    def test_tracking_threshold_is_inclusive_and_symmetric(self):
        observations = [7 * MS, 1, 5 * MS, 9 * MS, 2 * MS]
        up, down, below, stale = self.query(
            request("track", observations), request("track", observations, gap=8 * MS),
            request("track", observations, gap=2 * MS + 1), request(gap=2 * MS + 1))
        self.assertEqual(up, down)
        self.assertEqual(up["action"], "refit")
        self.assertEqual(up["gap_ns"], 5 * MS)
        self.assertEqual(up["interval_ns"], [1, 9 * MS])
        self.assertEqual(up["choices"][0]["recovery_ns"], [535 * MS, 435 * MS, 385 * MS])
        self.assertEqual(below, dict(stale, action="steady", interval_ns=[1, 9 * MS]))

    def test_incomplete_tracking_does_not_refit_or_forecast(self):
        views = [request("track", [1] * n, gap=8 * MS,
                         workloads=[job(0, 0, 0), job(0, 0, 1)]) for n in range(5)]
        for response in self.query(*views):
            self.assertEqual(response, {
                "action": "abstain", "gap_ns": 8 * MS, "interval_ns": None,
                "choices": [EMPTY_CHOICE, EMPTY_CHOICE],
            })

    def test_stable_restraint_and_adverse_forced_refit(self):
        # Two synthetic workloads per stable comparison. A single noisy view
        # changes both unconditional decisions despite unchanged execution costs.
        workloads = [job(0, 60 * MS, 96 * MS),
                     {"jobs": 132, "charges_ns": [0, 66 * MS, 105_600_000]}]
        costs = [[358 * MS, 378 * MS, 394 * MS], [394 * MS, 416 * MS, 433_600_000]]
        medians = [2_100_000] * 11 + [4 * MS]
        adaptive = self.query(*(request("track", [g] * 5, workloads=workloads)
                                for g in medians))
        forced = self.query(*(request(gap=g, workloads=workloads) for g in medians))
        self.assertTrue(all(r["action"] == "steady" and r["gap_ns"] == 2 * MS
                            for r in adaptive))

        def choices(row):
            return [c["budget"] for c in row["choices"]]

        def regret(rows):
            return sum(table[b - 2] - min(table) for row in rows
                       for table, b in zip(costs, choices(row)))

        same = sum(choices(a) == choices(f) for a, f in zip(adaptive, forced))
        self.assertEqual(same, 11)
        self.assertEqual(choices(forced[-1]), [4, 4])
        self.assertEqual(regret(adaptive), 0)
        self.assertEqual(regret(forced), 75_600_000)
        cost = len(forced) * 2 * MS
        self.assertEqual(cost, 24 * MS)
        self.assertEqual(regret(forced) + cost, 99_600_000)

    def test_genesis_selects_on_endpoint_evidence(self):
        partial, wide, measured, direct = self.query(
            request("assess", [8 * MS]),
            request("assess", [8 * MS, 2 * MS, 8 * MS, 8 * MS, 8 * MS]),
            request("assess", [9 * MS, 7 * MS, 8 * MS, 8 * MS, 7 * MS]),
            request(gap=8 * MS))
        for response, interval in [(partial, [0, 12 * MS]), (wide, [2 * MS, 8 * MS])]:
            self.assertEqual(response, {"action": "probe", "gap_ns": None,
                                        "choices": [EMPTY_CHOICE], "interval_ns": interval})
        self.assertEqual(measured, dict(direct, action="certain", interval_ns=[7 * MS, 9 * MS]))
        self.assertEqual(measured["choices"][0]["budget"], 4)

    def test_genesis_endpoint_tie_or_one_uncertain_workload_requires_probe(self):
        always = job(0, 800 * MS, 800 * MS)
        tie = job(0, 42 * MS, 96 * MS)
        complete, partial = self.query(
            request("assess", [2 * MS] * 5, workloads=[always, tie]),
            request("assess", [1], workloads=[always, job(0, 60 * MS, 96 * MS)]))
        for row in (complete, partial):
            self.assertEqual(row["action"], "probe")
            self.assertIsNone(row["gap_ns"])
            self.assertEqual(row["choices"], [EMPTY_CHOICE, EMPTY_CHOICE])

    def test_genesis_partial_robust_median_clipping_and_midpoint(self):
        stable = [job(0, 800 * MS, 800 * MS), job(800 * MS, 0, 800 * MS)]
        views = [[], [20 * MS], [7 * MS, 3 * MS], [8 * MS, 4 * MS, 5 * MS, 1]]
        expected = [6 * MS, 12 * MS, 3 * MS, 4 * MS]
        rows = self.query(*(request("assess", view, workloads=stable) for view in views))
        points = self.query(*(request(gap=g, workloads=stable) for g in expected))
        for row, point in zip(rows, points):
            self.assertEqual(row, dict(point, action="certain", interval_ns=[0, 12 * MS]))
            self.assertEqual([c["budget"] for c in row["choices"]], [2, 3])

    def test_reject_invalid_input_before_any_response(self):
        good = line(request())
        missing = request()
        del missing["gaps_ns"]
        bad = [
            good[:-1], good.replace(b"\n", b"\r\n"), b" " + good,
            b'{"mode":"forecast",' + good[1:], b"\xff\n", b"\n", b"[]\n",
            line(missing), line(request(extra=1)), line(request("other")),
            line(request(gaps=[1])), line(request("track", [1] * 6)),
            line(request("assess", [True])), line(request("track", [-1])),
            line(request(gap=False)), line(request(service_ns=[2, 3, 0])),
            line(request(service_ns=[1, 2])), line(request(tie_margin_ns=1.0)),
            line(request(change_threshold_ns=-1)), line(request(pause_upper_ns=-1)),
            line(request(workloads=[])), line(request(workloads=[job(0, 1)])),
            line(request(workloads=[job(0, True, 1)])),
            line(request(workloads=[dict(job(0, 1, 2), extra=1)])),
            line(request(workloads=[dict(job(0, 1, 2), jobs=0)])),
            line(request(workloads=[dict(job(0, 1, 2), jobs=119)])),
        ]
        for payload in bad:
            with self.subTest(payload=payload):
                result = invoke(payload)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
