#!/usr/bin/env python3
"""Independent SubNetAdaptive / SubNetGenesis evidence replay, AD0–AD14.

Run with python3 -IB formal.py problem.json schedule.json RUN_ID RAW_DIR
CHECKPOINT_FILE NEW_RESULT_FILE. Only validated evidence reaches score output.
Operator custody and acquisition eligibility are separate from this replay.
"""

import hashlib
import json
import os
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

LOCK = "ad1fa0ea931d1e7032d07b465b49f551315d51982fdc85887a31c443e4de4825"
BUDGETS = (2, 3, 4)
ABSTAIN = "ABSTAIN"
PHASES = ("initial", "signals", "holdout")
STREAMS = ("initial", "signals", "requests", "responses", "holdout")
STAMPS = (
    "started_ns", "ready_ns", "startup_release_ns",
    "initial_started_ns", "initial_done_ns", "initial_committed_ns",
    "signals_release_ns", "signals_started_ns", "signals_done_ns",
    "predictions_flushed_ns", "holdout_release_ns",
    "holdout_started_ns", "holdout_done_ns", "ended_ns",
)
BARRIERS = {"startup_release_ns", "initial_committed_ns", "signals_release_ns",
            "predictions_flushed_ns", "holdout_release_ns"}


def require(test, what):
    if not test:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate key")
    return obj


def reject_number(text):
    raise ValueError("noninteger " + text)


def parse(data):
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                     parse_float=reject_number, parse_constant=reject_number)
    require(wire(obj) == data, "noncanonical JSON")
    return obj


def fields(obj, names):
    require(type(obj) is dict and obj.keys() == set(names), "wrong object fields")


def vector(obj, count):
    require(type(obj) is list and len(obj) == count, "wrong array length")
    return obj


def number(x, floor=1):
    require(type(x) is int and x >= floor, "invalid integer")
    return x


def inventory(directory, names):
    require(stat.S_ISDIR(directory.lstat().st_mode), "expected raw directory")
    require({p.name for p in directory.iterdir()} == set(names),
            "unexpected raw inventory in " + directory.name)


def read_file(path):
    require(stat.S_ISREG(path.lstat().st_mode), "expected regular file " + path.name)
    return path.read_bytes()


def check_schedule(p, schedule, run_id):
    fields(schedule, ("schema", "run_id", "problem_sha256", "nonce", "worlds"))
    require(schedule["schema"] == "subnetadaptive-schedule/1" and
            schedule["run_id"] == run_id and schedule["problem_sha256"] == LOCK,
            "schedule identity")
    require(type(schedule["nonce"]) is str and
            re.fullmatch("[0-9a-f]{64}", schedule["nonce"]), "schedule nonce")
    levels = p["pause_levels_ns"]
    masks = [[], []]
    exposed = []
    for planned, private in zip(p["worlds"], vector(schedule["worlds"], 4)):
        fields(private, ("id", "pauses_ns", "genesis"))
        require(private["id"] == planned["id"], "schedule world order")
        sequence = [p["initial_pause_ns"]] + vector(private["pauses_ns"], 6)
        require(all(number(x) in levels for x in sequence), "epoch pause")
        require(sum(x != y for x, y in zip(sequence, sequence[1:])) == 3,
                "epoch transitions")
        masked = 0
        for k, c in enumerate(vector(private["genesis"], 2)):
            fields(c, ("id", "pause_ns", "masked"))
            require(c["id"] == planned["genesis"][k]["id"], "candidate order")
            require(number(c["pause_ns"]) in levels and type(c["masked"]) is bool,
                    "candidate schedule")
            masked += int(c["masked"])
            (masks[k] if c["masked"] else exposed).append(c["pause_ns"])
        require(masked == 1, "world mask count")
    require(all(sorted(group) == levels for group in masks) and
            sorted(exposed) == sorted(levels * 2), "candidate balance")


def check_run(p, run, run_id, schedule_sha):
    fields(run, BARRIERS | {"schema", "run_id", "problem_sha256",
                            "schedule_sha256", "controller_pid", "worlds"})
    require(run["schema"] == "subnetadaptive-run/1" and run["run_id"] == run_id and
            run["problem_sha256"] == LOCK and run["schedule_sha256"] == schedule_sha,
            "run binding")
    pids = {number(run["controller_pid"])}
    for planned, child in zip(p["worlds"], vector(run["worlds"], 4)):
        fields(child, (set(STAMPS) - BARRIERS) | {"id", "pid", "ppid", "exitcode"})
        require(child["id"] == planned["id"], "process order")
        require(number(child["pid"]) not in pids and
                number(child["ppid"]) == run["controller_pid"] and
                number(child["exitcode"], 0) == 0, "world process")
        pids.add(child["pid"])
        timeline = [number((run if t in BARRIERS else child)[t]) for t in STAMPS]
        require(timeline == sorted(timeline), "world barriers")
    for phase in PHASES:
        left = max(w[phase + "_started_ns"] for w in run["worlds"])
        right = min(w[phase + "_done_ns"] for w in run["worlds"])
        require(left < right, phase + " lacks common overlap")


@dataclass(frozen=True)
class Sample:
    spans: list
    gaps: list
    recovery: int


class Trials:
    """Consume records in required order, checking the clock at every step."""

    def __init__(self, data, child, phase, interruption, digests):
        require(data.endswith(b"\n"), "unterminated trial stream")
        self.rows = iter(data[:-1].split(b"\n"))
        self.cursor = child[phase + "_started_ns"]
        self.end = child[phase + "_done_ns"]
        self.interruption = interruption
        self.digests = digests

    def take(self, label, budget, repeat, size, pause):
        row = next(self.rows, None)
        require(row is not None, "missing trial " + label)
        trial = parse(row + b"\n")
        fields(trial, ("id", "budget", "repeat", "pause_begin_ns", "enqueued_ns",
                       "resume_ns", "jobs"))
        require(trial["id"] == label and number(trial["budget"]) == budget and
                number(trial["repeat"], 0) == repeat, "trial order " + label)
        begin = trial["pause_begin_ns"]
        queue = number(trial["enqueued_ns"])
        resume = number(trial["resume_ns"])
        require(queue <= resume, "resume before enqueue " + label)
        if repeat == 0:
            require(begin is None and self.cursor <= queue, "saturation time " + label)
        else:
            require(self.cursor <= number(begin) <= queue < begin + self.interruption <= resume,
                    "burst time " + label)

        previous = resume
        spans, gaps = [], []
        for index, job in enumerate(vector(trial["jobs"], size)):
            fields(job, ("job_id", "start_ns", "finish_ns", "digest"))
            require(number(job["job_id"]) == index + 1 and
                    job["digest"] == self.digests[index], "job identity " + label)
            start, finish = number(job["start_ns"]), number(job["finish_ns"])
            require(previous <= start < finish, "job timing " + label)
            if index % budget == 0:
                batch_start = start
                if index:
                    require(start - previous >= pause, "short batch pause " + label)
                    gaps.append(start - previous)
            if (index + 1) % budget == 0:
                spans.append(finish - batch_start)
            previous = finish
        require(previous <= self.end, "trial outside phase " + label)
        self.cursor = previous
        return Sample(spans, gaps, previous - resume)

    def triplet(self, label, repeat, size, pause, offset):
        pivot = offset % len(BUDGETS)
        measured = {}
        for b in BUDGETS[pivot:] + BUDGETS[:pivot]:
            measured[b] = self.take(label, b, repeat, size, pause).recovery
        return [measured[b] for b in BUDGETS]

    def close(self):
        require(next(self.rows, None) is None, "unexpected trial")


def median(values):
    return sorted(values)[(len(values) - 1) // 2]


def forecast(service, count, gap):
    return [(count // b) * t + (count // b - 1) * gap
            for b, t in zip(BUDGETS, service)]


def charges(world, count):
    return [count * price for price in world["charge_per_job_ns"]]


def totals(recoveries, fees):
    return [time + fee for time, fee in zip(recoveries, fees)]


def cheapest(costs):
    return BUDGETS[costs.index(min(costs))]


def decide(costs, margin):
    for b, cost in zip(BUDGETS, costs):
        if all(cost + margin < other for j, other in zip(BUDGETS, costs) if j != b):
            return b
    return ABSTAIN


def execute(decision, fallback):
    return fallback if decision == ABSTAIN else decision


def regret(costs, budget):
    return costs[BUDGETS.index(budget)] - min(costs)


class Transcript:
    """Reconstruct policy calls entirely from measurements and the public plan."""

    def __init__(self, p, world, service):
        self.p = p
        self.world = world
        self.service = service
        self.requests = bytearray()
        self.responses = bytearray()

    def call(self, mode, established, gaps, counts):
        margin = self.p["tie_margin_ns"]
        threshold = self.p["change_threshold_ns"]
        upper = self.p["pause_upper_ns"]
        workloads = [dict(jobs=n, charges_ns=charges(self.world, n)) for n in counts]
        self.requests.extend(wire(dict(
            mode=mode, service_ns=self.service, established_gap_ns=established,
            gaps_ns=gaps, workloads=workloads, tie_margin_ns=margin,
            change_threshold_ns=threshold, pause_upper_ns=upper)))

        def predictions(at):
            choices = []
            for task in workloads:
                values = forecast(self.service, task["jobs"], at)
                pick = decide(totals(values, task["charges_ns"]), margin)
                choices.append(dict(recovery_ns=values, budget=pick))
            return choices

        interval = [min(gaps), max(gaps)] if len(gaps) == 5 else None
        gap = established
        if mode == "forecast":
            action = "forecast"
        elif mode == "track":
            if interval is None:
                action = "abstain"
            elif abs(median(gaps) - established) >= threshold:
                action, gap = "refit", median(gaps)
            else:
                action = "steady"
        else:
            if interval is None:
                interval = [0, upper]
            low, high = (predictions(endpoint) for endpoint in interval)
            if all(x["budget"] != ABSTAIN and x["budget"] == y["budget"]
                   for x, y in zip(low, high)):
                action = "certain"
                gap = min(interval[1], max(interval[0], median(gaps)))
            else:
                action, gap = "probe", None
        if action in ("abstain", "probe"):
            choices = [dict(recovery_ns=None, budget=ABSTAIN) for _ in counts]
        else:
            choices = predictions(gap)
        response = dict(action=action, gap_ns=gap, interval_ns=interval, choices=choices)
        self.responses.extend(wire(response))
        return response


@dataclass(frozen=True)
class Comparison:
    label: str
    observed: list
    frozen: list
    adaptive: list
    forced: list
    fees: list


@dataclass(frozen=True)
class Epoch:
    world: str
    label: str
    changed: bool
    action: str
    pause: int
    cases: list


def replay_world(p, plan, private, clock, streams, hashes, digests):
    wid = plan["id"]
    initial_pause = p["initial_pause_ns"]
    short_count = p["monitor_batches"] * 2

    def phase(name):
        return Trials(streams[name], clock, name, p["interruption_ns"], digests)

    initial = phase("initial")
    baseline = [initial.take(wid + "B" + str(b), b, 0, b * p["baseline_batches"],
                             initial_pause) for b in BUDGETS]
    initial.close()
    service = [median(s.spans) for s in baseline]
    origin = median(baseline[0].gaps)
    transcript = Transcript(p, plan, service)
    frozen_epochs, frozen_candidates = [], []
    for e in plan["epochs"]:
        reply = transcript.call("forecast", origin, [], e["jobs"])
        frozen_epochs.append(dict(id=e["id"], choices=reply["choices"]))
    for c in plan["genesis"]:
        reply = transcript.call("forecast", origin, [], [c["jobs"]])
        frozen_candidates.append(dict(id=c["id"], choices=reply["choices"]))
    first = dict(id=wid, initial_sha256=hashes["initial_sha256"],
                 service_ns=service, gap_ns=origin, epochs=frozen_epochs,
                 genesis=frozen_candidates)

    signals = phase("signals")
    adaptive_epochs, observed_medians = [], []
    estimate = origin
    for e, pause in zip(plan["epochs"], private["pauses_ns"]):
        view = signals.take(e["id"] + "M", 2, 0, short_count, pause).gaps
        observed_medians.append(median(view))
        reply = transcript.call("track", estimate, view, e["jobs"])
        adaptive_epochs.append(dict(id=e["id"], response=reply))
        estimate = reply["gap_ns"]
    partial = signals.take(wid + "X", 2, 0, short_count, initial_pause).gaps[:1]
    incomplete = transcript.call("track", estimate, partial, plan["epochs"][-1]["jobs"][:1])
    abstained = (incomplete["action"] == "abstain" and incomplete["gap_ns"] == estimate and
                 incomplete["choices"] == [dict(budget=ABSTAIN, recovery_ns=None)])

    available = True
    routed = []
    for k, c in enumerate(plan["genesis"]):
        label = c["id"]
        secret = private["genesis"][k]
        pause = secret["pause_ns"]
        view = signals.take(label + "P", 2, 0, short_count, pause).gaps
        pilot = transcript.call("assess", origin, view[:1] if secret["masked"] else view,
                                [c["jobs"]])
        selected = available and pilot["action"] == "probe"
        if selected:
            available = False
        probe = None
        if selected or k == 0:
            fresh = signals.take(label + "Q", 2, 0, short_count, pause)
            probe = transcript.call("assess", origin, fresh.gaps, [c["jobs"]])
        routed.append(dict(id=label, pilot=pilot, selected=selected, probe=probe,
                           adaptive=(probe if selected else pilot)["choices"][0],
                           fixed=(probe if k == 0 else pilot)["choices"][0]))
    signals.close()
    require(transcript.requests == streams["requests"], "policy request mismatch " + wid)
    require(transcript.responses == streams["responses"], "policy response mismatch " + wid)
    second = dict(id=wid, signals_sha256=hashes["signals_sha256"],
                  requests_sha256=hashes["requests_sha256"],
                  responses_sha256=hashes["responses_sha256"], epochs=adaptive_epochs,
                  incomplete=incomplete, genesis=routed)

    holdout = phase("holdout")
    last_pause = initial_pause
    epochs = []
    for i, e in enumerate(plan["epochs"]):
        pause = private["pauses_ns"][i]
        response = adaptive_epochs[i]["response"]
        cases = []
        for j, n in enumerate(e["jobs"]):
            label = e["id"] + "H" + str(j + 1)
            measured = holdout.triplet(label, 1, n, pause, i + j)
            cases.append(Comparison(
                label, measured, frozen_epochs[i]["choices"][j]["recovery_ns"],
                response["choices"][j]["recovery_ns"],
                forecast(service, n, observed_medians[i]), charges(plan, n)))
        epochs.append(Epoch(wid, e["id"], pause != last_pause, response["action"],
                            pause, cases))
        last_pause = pause
    candidates = []
    for k, c in enumerate(plan["genesis"]):
        hidden = private["genesis"][k]
        n = c["jobs"]
        repeats = [holdout.triplet(c["id"], r, n, hidden["pause_ns"], k + r - 1)
                   for r in (1, 2)]
        candidates.append(candidate_result(
            hidden, routed[k], frozen_candidates[k]["choices"][0]["recovery_ns"],
            charges(plan, n), repeats, p["tie_margin_ns"]))
    holdout.close()
    return first, second, epochs, candidates, abstained


@dataclass(frozen=True)
class Candidate:
    row: dict
    probed: bool
    changed: bool


def candidate_result(hidden, route, frozen, fees, repeats, margin):
    realized = [totals(x, fees) for x in repeats]
    a, b = (decide(x, margin) for x in realized)
    reference = a if a == b else ABSTAIN
    fallback = cheapest(totals(frozen, fees))
    row = dict(id=hidden["id"], masked=hidden["masked"],
               selected=route["selected"], reference=reference)
    for name in ("adaptive", "fixed"):
        pick = route[name]["budget"]
        executed = execute(pick, fallback)
        row[name] = pick
        row[name + "_executed"] = executed
        row[name + "_regret_ns"] = sum(regret(x, executed) for x in realized)
    before = execute(route["pilot"]["choices"][0]["budget"], fallback)
    changed = route["selected"] and row["adaptive_executed"] != before
    return Candidate(row, route["probe"] is not None, changed)


def genesis_score(groups):
    rows = [c.row for group in groups.values() for c in group]
    worlds = [dict(id=wid, candidates=[c.row for c in group]) for wid, group in groups.items()]
    ap = sum(x["selected"] for x in rows)
    fp = sum(group[0].probed for group in groups.values())
    union = sum(c.probed for group in groups.values() for c in group)
    per_world = all(sum(c.probed and c.row["selected"] for c in group) == 1
                    and group[0].probed for group in groups.values())
    decisive = [r for r in rows if r["reference"] != ABSTAIN]
    changed = any(c.changed for group in groups.values() for c in group)
    ac = sum(r["adaptive"] == r["reference"] for r in decisive)
    fc = sum(r["fixed"] == r["reference"] for r in decisive)
    ar = sum(r["adaptive_regret_ns"] for r in rows)
    fr = sum(r["fixed_regret_ns"] for r in rows)
    checks = dict(
        budget=per_world and ap == fp == 4 and union <= 8,
        selectivity=ap == 4 and all(r["selected"] == r["masked"] for r in rows),
        reference=len(decisive) == 8 and changed,
        accuracy=ac >= 7 and ac > fc,
        regret=fr > 0 and 10 * ar <= 7 * fr)
    return dict(worlds=worlds, adaptive_probes=ap, fixed_probes=fp, union_probes=union,
                observed_decisive=len(decisive), adaptive_correct=ac, fixed_correct=fc,
                adaptive_regret_ns=ar, fixed_regret_ns=fr, checks=checks,
                empirical_pass=all(checks.values()))


def primary_score(epochs, margin, numerator=1, denominator=1):
    result = dict(changes=0, stable=0, detected=0, false_alarms=0, comparisons=0,
                  frozen_regret_ns=0, adaptive_regret_ns=0, observed_wins=[0, 0, 0],
                  observed_decisive=0, frozen_decisive=0, adaptive_decisive=0)
    worlds = {}
    for epoch in epochs:
        result["changes" if epoch.changed else "stable"] += 1
        if epoch.action == "refit":
            result["detected" if epoch.changed else "false_alarms"] += 1
        cases = []
        for case in epoch.cases:
            fees = [x * numerator // denominator for x in case.fees]
            observed = totals(case.observed, fees)
            locked = totals(case.frozen, fees)
            winner = decide(observed, margin)
            frozen = decide(locked, margin)
            adaptive = decide(totals(case.adaptive, fees), margin)
            old = cheapest(locked)
            new = execute(adaptive, old)
            fr, ar = regret(observed, old), regret(observed, new)
            cases.append(dict(id=case.label, observed_ns=case.observed,
                              winner=winner, frozen=frozen, adaptive=adaptive,
                              frozen_executed=old, adaptive_executed=new,
                              frozen_regret_ns=fr, adaptive_regret_ns=ar))
            result["comparisons"] += 1
            result["frozen_regret_ns"] += fr
            result["adaptive_regret_ns"] += ar
            if winner != ABSTAIN:
                result["observed_wins"][BUDGETS.index(winner)] += 1
                result["observed_decisive"] += 1
            result["frozen_decisive"] += int(frozen != ABSTAIN)
            result["adaptive_decisive"] += int(adaptive != ABSTAIN)
        worlds.setdefault(epoch.world, []).append(dict(
            id=epoch.label, changed=epoch.changed, action=epoch.action, cases=cases))
    return result, [dict(id=wid, epochs=rows) for wid, rows in worlds.items()]


def evaluate(epochs, incomplete, margin):
    primary, worlds = primary_score(epochs, margin)
    controls = dict(incomplete_abstentions=incomplete, stable_same_choices=0,
                    forced_refits=0, forced_regret_ns=0, adaptive_stable_regret_ns=0,
                    forced_cost_ns=0)
    reversals = all(primary["observed_wins"])
    rows = [epoch for w in worlds for epoch in w["epochs"]]
    for epoch, row in zip(epochs, rows):
        if epoch.changed:
            target = (2 if epoch.pause == 2_000_000 else
                      4 if epoch.world in ("W01", "W03") else 3)
            reversals &= any(r["winner"] == target and
                             (target == 2 or r["frozen_executed"] != target)
                             for r in row["cases"])
            continue
        controls["forced_refits"] += 1
        controls["forced_cost_ns"] += 2_000_000
        matched = True
        for case, r in zip(epoch.cases, row["cases"]):
            pick = decide(totals(case.forced, case.fees), margin)
            forced = execute(pick, r["frozen_executed"])
            controls["forced_regret_ns"] += regret(totals(case.observed, case.fees), forced)
            controls["adaptive_stable_regret_ns"] += r["adaptive_regret_ns"]
            matched &= forced == r["adaptive_executed"]
        controls["stable_same_choices"] += int(matched)
    checks = dict(
        detection=10 * primary["detected"] >= 9 * primary["changes"],
        false_alarms=10 * primary["false_alarms"] <= primary["stable"],
        regret=primary["frozen_regret_ns"] > 0 and
               10 * primary["adaptive_regret_ns"] <= 7 * primary["frozen_regret_ns"],
        reversals=reversals, incomplete=incomplete == 4,
        forced_refit=controls["stable_same_choices"] >= 10 and
                     controls["forced_regret_ns"] + controls["forced_cost_ns"] >
                     controls["adaptive_stable_regret_ns"])
    sensitivity = []
    for name, scale, divisor, m in (("cost-80", 4, 5, margin), ("cost-120", 6, 5, margin),
                                    ("margin-0", 1, 1, 0), ("margin-4ms", 1, 1, 4_000_000)):
        sensitivity.append(dict(id=name, primary=primary_score(epochs, m, scale, divisor)[0]))
    return dict(worlds=worlds, primary=primary, controls=controls, sensitivity=sensitivity,
                checks=checks, empirical_pass=all(checks.values()))


def score(problem_path, schedule_path, run_id, raw, checkpoint_path):
    require(re.fullmatch("sad-[0-9a-f]{14}", run_id), "invalid run id")
    problem_bytes = read_file(problem_path)
    require(sha(problem_bytes) == LOCK, "wrong problem")
    p = parse(problem_bytes)
    schedule_bytes = read_file(schedule_path)
    schedule_sha = sha(schedule_bytes)
    schedule = parse(schedule_bytes)
    check_schedule(p, schedule, run_id)

    inventory(raw, ["run.json", "initial.json", "predictions.json"] +
              [w["id"] for w in p["worlds"]])
    run_bytes = read_file(raw / "run.json")
    run = parse(run_bytes)
    check_run(p, run, run_id, schedule_sha)
    initial = read_file(raw / "initial.json")
    predictions = read_file(raw / "predictions.json")
    checkpoint = read_file(checkpoint_path)
    require(checkpoint == ("PREDICTIONS_SHA256 " + sha(predictions) + "\n").encode("ascii"),
            "external checkpoint mismatch")
    source = dict(problem_sha256=LOCK, schedule_sha256=schedule_sha, run_sha256=sha(run_bytes),
                  initial_sha256=sha(initial), predictions_sha256=sha(predictions),
                  checkpoint_sha256=sha(checkpoint), worlds=[])

    # Each occurrence of a given decimal job ID has identical workload bytes.
    # Derive the expectations independently and compare each receipt against them.
    largest = max(max(e["jobs"]) for w in p["worlds"] for e in w["epochs"])
    digests = [hashlib.pbkdf2_hmac("sha256", str(j).encode("ascii"),
               b"subnetcalibration-v1", p["pbkdf2_iterations"], dklen=32).hex()
               for j in range(1, largest + 1)]
    expected_initial = dict(schema="subnetadaptive-initial/1", run_id=run_id,
                            problem_sha256=LOCK, worlds=[])
    expected_predictions = dict(schema="subnetadaptive-predictions/1", run_id=run_id,
                                problem_sha256=LOCK, schedule_sha256=schedule_sha,
                                initial_sha256=sha(initial), worlds=[])
    epochs, candidates, incomplete = [], {}, 0
    for w, private, clock in zip(p["worlds"], schedule["worlds"], run["worlds"]):
        directory = raw / w["id"]
        inventory(directory, [s + ".jsonl" for s in STREAMS])
        streams = {s: read_file(directory / (s + ".jsonl")) for s in STREAMS}
        hashes = {s + "_sha256": sha(data) for s, data in streams.items()}
        source["worlds"].append(dict(id=w["id"], **hashes))
        first, second, cases, group, abstained = replay_world(
            p, w, private, clock, streams, hashes, digests)
        expected_initial["worlds"].append(first)
        expected_predictions["worlds"].append(second)
        epochs.extend(cases)
        candidates[w["id"]] = group
        incomplete += int(abstained)
    # Whole-byte comparisons also enforce unique keys, exact data types, and framing.
    require(wire(expected_initial) == initial, "initial checkpoint replay mismatch")
    require(wire(expected_predictions) == predictions, "prediction replay mismatch")
    return dict(schema="subnetadaptive-score/1", run_id=run_id, source=source,
                genesis=genesis_score(candidates), **evaluate(epochs, incomplete, p["tie_margin_ns"]))


def main(argv):
    require(len(argv) == 7, "expected problem schedule RUN_ID raw checkpoint new_result")
    problem, schedule = Path(argv[1]), Path(argv[2])
    raw, checkpoint, target = map(Path, argv[4:])
    for path in (schedule, checkpoint, target):
        require(not path.resolve().is_relative_to(raw.resolve()), "path inside raw")
    require(not os.path.lexists(target), "result already exists")
    encoded = wire(score(problem, schedule, argv[3], raw, checkpoint))
    output = target.open("xb")
    try:
        with output:
            output.write(encoded)
    except BaseException:
        target.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    try:
        main(sys.argv)
    except (OSError, ValueError, TypeError, OverflowError, RecursionError) as error:
        print("formal:", error, file=sys.stderr)
        sys.exit(1)
