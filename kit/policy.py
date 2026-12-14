"""SubNetAdaptive observation-only policy. Run as python3 -IB policy.py."""

import json
import sys


BUDGETS = (2, 3, 4)
FIELDS = {
    "mode", "service_ns", "established_gap_ns", "gaps_ns", "workloads",
    "tie_margin_ns", "change_threshold_ns", "pause_upper_ns",
}
ABSTAIN = "ABSTAIN"


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)
            + "\n").encode("utf-8")


def require(condition):
    if not condition:
        raise ValueError("invalid observation")


def integer(value, minimum=0):
    return type(value) is int and value >= minimum


def vector(values, minimum=0):
    return (type(values) is list and len(values) == len(BUDGETS)
            and all(integer(v, minimum) for v in values))


def parse(line):
    request = json.loads(line.decode("utf-8"))
    # Byte equality also rejects duplicate keys, surplus whitespace and missing LF.
    require(type(request) is dict and set(request) == FIELDS)
    require(canonical(request) == line)
    require(request["mode"] in ("forecast", "track", "assess"))
    require(vector(request["service_ns"], 1))
    require(integer(request["established_gap_ns"]))
    require(integer(request["tie_margin_ns"]))
    require(integer(request["change_threshold_ns"], 1))
    require(integer(request["pause_upper_ns"], 1))
    gaps = request["gaps_ns"]
    require(type(gaps) is list and len(gaps) <= 5 and all(integer(g) for g in gaps))
    require(request["mode"] != "forecast" or not gaps)
    workloads = request["workloads"]
    require(type(workloads) is list and workloads)
    for item in workloads:
        require(type(item) is dict and set(item) == {"jobs", "charges_ns"})
        # The frozen horizons consist entirely of full batches for each budget.
        n = item["jobs"]
        require(integer(n, 1) and all(n % b == 0 for b in BUDGETS))
        require(vector(item["charges_ns"]))
    return request


def lower_median(values):
    return sorted(values)[(len(values) - 1) // 2]


def choice(request, workload, gap):
    n = workload["jobs"]
    recovery = [
        (n // b) * service + (n // b - 1) * gap
        for b, service in zip(BUDGETS, request["service_ns"])
    ]
    costs = [r + c for r, c in zip(recovery, workload["charges_ns"])]
    first, second, _ = sorted(range(len(BUDGETS)), key=costs.__getitem__)
    decisive = costs[second] - costs[first] > request["tie_margin_ns"]
    return {"recovery_ns": recovery, "budget": BUDGETS[first] if decisive else ABSTAIN}


def robust(request, interval):
    # Each charged objective difference is affine in the common gap. Checking
    # the same strict winner at both endpoints covers the entire interval.
    low, high = interval
    for workload in request["workloads"]:
        winner = choice(request, workload, low)["budget"]
        if winner == ABSTAIN or winner != choice(request, workload, high)["budget"]:
            return False
    return True


def respond(request):
    mode = request["mode"]
    gap = request["established_gap_ns"]
    gaps = request["gaps_ns"]
    complete = len(gaps) == 5
    interval = [min(gaps), max(gaps)] if complete else None
    if mode == "forecast":
        action = "forecast"
    elif mode == "track":
        action = "abstain"
        if complete:
            observed = lower_median(gaps)
            if abs(observed - gap) >= request["change_threshold_ns"]:
                action, gap = "refit", observed
            else:
                action = "steady"
    else:
        if not complete:
            interval = [0, request["pause_upper_ns"]]
        if robust(request, interval):
            action = "certain"
            point = lower_median(gaps) if gaps else sum(interval) // 2
            gap = max(interval[0], min(point, interval[1]))
        else:
            action, gap = "probe", None

    if action in ("abstain", "probe"):
        choices = [{"recovery_ns": None, "budget": ABSTAIN} for _ in request["workloads"]]
    else:
        choices = [choice(request, item, gap) for item in request["workloads"]]
    return {"action": action, "gap_ns": gap, "interval_ns": interval, "choices": choices}


def main():
    if len(sys.argv) != 1:
        return 2
    for line in sys.stdin.buffer:
        try:
            result = respond(parse(line))
        except (ValueError, RecursionError):
            return 1
        sys.stdout.buffer.write(canonical(result))
        sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
