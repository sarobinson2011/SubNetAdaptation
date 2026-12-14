"""Engineering replay of SubNetAdaptive AD0–AD14 and SubNetGenesis G1–G4."""
import hashlib
import json
import re
import sys
from functools import lru_cache
from pathlib import Path

PROBLEM = "ad1fa0ea931d1e7032d07b465b49f551315d51982fdc85887a31c443e4de4825"
BUDGETS = (2, 3, 4)
ABSTAIN = "ABSTAIN"
PHASES = ("initial", "signals", "holdout")
STREAMS = PHASES + ("requests", "responses")
TIMES = ("started_ns ready_ns startup_release_ns initial_started_ns initial_done_ns "
         "initial_committed_ns signals_release_ns signals_started_ns signals_done_ns "
         "predictions_flushed_ns holdout_release_ns holdout_started_ns holdout_done_ns "
         "ended_ns").split()
BARRIERS = {"startup_release_ns", "initial_committed_ns", "signals_release_ns",
            "predictions_flushed_ns", "holdout_release_ns"}


def require(valid, message):
    if not valid:
        raise ValueError(message)


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def read(path):
    require(path.is_file() and not path.is_symlink(), f"expected regular file {path}")
    return path.read_bytes()


def decode(data):
    # A byte round trip also rejects duplicate keys, alternate escaping, extra
    # whitespace, missing newlines and multiple JSON records on one line.
    value = json.loads(data.decode("utf-8"))
    require(encode(value) == data, "noncanonical JSON")
    return value


def sha(data):
    return hashlib.sha256(data).hexdigest()


def directory(path, names):
    require(path.is_dir() and not path.is_symlink(), f"expected directory {path}")
    require({p.name for p in path.iterdir()} == set(names), f"wrong contents of {path}")


def fields(row, keys):
    require(type(row) is dict and row.keys() == set(keys), "wrong object fields")


def array(values, size):
    require(type(values) is list and len(values) == size, f"expected array of length {size}")
    return values


def positive(value):
    require(type(value) is int and value > 0, "expected positive integer")
    return value


def header(kind, rid):
    return dict(schema=f"subnetadaptive-{kind}/1", run_id=rid, problem_sha256=PROBLEM)


def check_header(row, expected, extra):
    fields(row, set(expected) | set(extra))
    for key in expected:
        require(row[key] == expected[key], f"incorrect {key}")


def check_schedule(p, schedule, rid):
    check_header(schedule, header("schedule", rid), {"nonce", "worlds"})
    require(re.fullmatch(r"[0-9a-f]{64}", schedule["nonce"]), "nonce")
    levels = p["pause_levels_ns"]
    masked = [[], []]
    full = []
    for public, private in zip(p["worlds"], array(schedule["worlds"], 4)):
        fields(private, {"id", "pauses_ns", "genesis"})
        require(private["id"] == public["id"], "schedule world order")
        pauses = array(private["pauses_ns"], 6)
        require(all(positive(t) in levels for t in pauses), "pause value")
        before = [p["initial_pause_ns"]] + pauses[:-1]
        require(sum(u != v for u, v in zip(before, pauses)) == 3, "switch count")
        candidates = array(private["genesis"], 2)
        for pos, candidate in enumerate(candidates):
            fields(candidate, {"id", "pause_ns", "masked"})
            require(candidate["id"] == public["genesis"][pos]["id"], "candidate order")
            require(type(candidate["masked"]) is bool, "mask type")
            target = masked[pos] if candidate["masked"] else full
            target.append(positive(candidate["pause_ns"]))
        require(candidates[0]["masked"] != candidates[1]["masked"], "mask count")
    require(all(sorted(column) == levels for column in masked), "masked placement")
    require(sorted(full) == sorted(levels * 2), "complete placement")


def check_run(p, run, rid, schedule_hash):
    expected = dict(header("run", rid), schedule_sha256=schedule_hash)
    check_header(run, expected, BARRIERS | {"worlds", "controller_pid"})
    controller = positive(run["controller_pid"])
    pids = {controller}
    for public, child in zip(p["worlds"], array(run["worlds"], 4)):
        fields(child, (set(TIMES) - BARRIERS) | {"id", "pid", "ppid", "exitcode"})
        require(child["id"] == public["id"], "process order")
        pid = positive(child["pid"])
        require(pid not in pids and positive(child["ppid"]) == controller, "process identity")
        require(type(child["exitcode"]) is int and child["exitcode"] == 0, "process exit")
        pids.add(pid)
        times = [positive((run if key in BARRIERS else child)[key]) for key in TIMES]
        require(times == sorted(times), "phase order")
    for phase in PHASES:
        latest = max(child[phase + "_started_ns"] for child in run["worlds"])
        earliest = min(child[phase + "_done_ns"] for child in run["worlds"])
        require(latest < earliest, f"no common overlap in {phase}")


@lru_cache(maxsize=None)
def expected_digest(job_id, iterations):
    # Inputs repeat across captures. Derive the table only from the problem
    # and the expected sequential ID, and check every occurrence against it.
    return hashlib.pbkdf2_hmac("sha256", str(job_id).encode("ascii"),
                               b"subnetcalibration-v1", iterations, dklen=32).hex()


def median(xs):
    return sorted(xs)[(len(xs) - 1) // 2]


class Phase:
    """Consume exactly the scheduled trials, with an independent phase clock bound."""
    def __init__(self, p, child, phase, stream):
        self.p = p
        self.rows = iter(stream.splitlines(keepends=True))
        self.clock = child[phase + "_started_ns"]
        self.end = child[phase + "_done_ns"]

    def done(self):
        require(next(self.rows, None) is None, "extra trial")

    def trial(self, label, b, repeat, count, pause):
        row = decode(next(self.rows))
        fields(row, "id budget repeat pause_begin_ns enqueued_ns resume_ns jobs".split())
        require(row["id"] == label and positive(row["budget"]) == b and
                type(row["repeat"]) is int and row["repeat"] == repeat, f"trial {label}")
        start = row["pause_begin_ns"]
        enqueue = positive(row["enqueued_ns"])
        resume = positive(row["resume_ns"])
        require(enqueue <= resume, "admission after resume")
        if repeat:
            deadline = positive(start) + self.p["interruption_ns"]
            require(start <= enqueue < deadline <= resume, "burst interruption")
        else:
            require(start is None, "saturation pause")
            start = enqueue
        require(self.clock <= start, "overlapping or early trial")
        prev = resume
        service, gaps = [], []
        for index, job in enumerate(array(row["jobs"], count)):
            fields(job, ("job_id", "start_ns", "finish_ns", "digest"))
            require(positive(job["job_id"]) == index + 1, "job order")
            expected = expected_digest(index + 1, self.p["pbkdf2_iterations"])
            require(job["digest"] == expected, "workload digest")
            t = positive(job["start_ns"])
            end = positive(job["finish_ns"])
            require(prev <= t < end <= self.end, "job timing")
            if index % b == 0:
                batch_start = t
                if index:
                    require(t - prev >= pause, "batch pause too short")
                    gaps.append(t - prev)
            if (index + 1) % b == 0:
                service.append(end - batch_start)
            prev = end
        self.clock = prev
        return prev - resume, service, gaps

    def monitor(self, label, pause):
        return self.trial(label, 2, 0, 2 * self.p["monitor_batches"], pause)[2]

    def reference(self, label, repeat, count, pause, shift):
        by_budget = {}
        offset = shift % 3
        for b in BUDGETS[offset:] + BUDGETS[:offset]:
            by_budget[b] = self.trial(label, b, repeat, count, pause)[0]
        return [by_budget[b] for b in BUDGETS]


def objectives(recovery, charges):
    return [x + c for x, c in zip(recovery, charges)]


def best(values):
    return BUDGETS[values.index(min(values))]


def decision(values, margin):
    low, second, _ = sorted(values)
    return best(values) if second - low > margin else ABSTAIN


def execute(choice, fallback):
    return fallback if choice == ABSTAIN else choice


def regret(values, b):
    return values[b - 2] - min(values)


def workload(w, n):
    return dict(jobs=n, charges_ns=[n * c for c in w["charge_per_job_ns"]])


class Replay:
    """Recreate the observation pipe without taking decisions from receipts."""
    def __init__(self, problem, service):
        self.p = problem
        self.service = service
        self.requests = []
        self.responses = []

    def point(self, task, gap):
        if gap is None:
            return dict(budget=ABSTAIN, recovery_ns=None)
        recovery = []
        for b, elapsed in zip(BUDGETS, self.service):
            batches = task["jobs"] // b
            recovery.append(batches * elapsed + (batches - 1) * gap)
        charged = objectives(recovery, task["charges_ns"])
        return dict(budget=decision(charged, self.p["tie_margin_ns"]), recovery_ns=recovery)

    def call(self, mode, baseline, gaps, tasks):
        params = {k: self.p[k] for k in ("tie_margin_ns", "change_threshold_ns", "pause_upper_ns")}
        req = dict(params, mode=mode, service_ns=self.service, established_gap_ns=baseline,
                   gaps_ns=gaps, workloads=tasks)
        self.requests.append(encode(req))
        complete = len(gaps) == 5
        interval = [min(gaps), max(gaps)] if complete else None
        gap = forecast = baseline
        action = "forecast"
        if mode == "track":
            if not complete:
                action, forecast = "abstain", None
            elif abs(median(gaps) - baseline) >= params["change_threshold_ns"]:
                action = "refit"
                gap = forecast = median(gaps)
            else:
                action = "steady"
        elif mode == "assess":
            lo, hi = interval = interval or [0, params["pause_upper_ns"]]
            lower = [self.point(t, lo)["budget"] for t in tasks]
            upper = [self.point(t, hi)["budget"] for t in tasks]
            if ABSTAIN not in lower and lower == upper:
                action = "certain"
                gap = forecast = max(lo, min(hi, median(gaps))) if gaps else (lo + hi) // 2
            else:
                action, gap, forecast = "probe", None, None
        resp = dict(action=action, gap_ns=gap, interval_ns=interval,
                    choices=[self.point(t, forecast) for t in tasks])
        self.responses.append(encode(resp))
        return resp


def reconstruct(p, world, private, child, root):
    wid = world["id"]
    directory(root, [s + ".jsonl" for s in STREAMS])
    streams = {s: read(root / (s + ".jsonl")) for s in STREAMS}
    source = {"id": wid, **{s + "_sha256": sha(data) for s, data in streams.items()}}
    initial, signals, holdout = [Phase(p, child, s, streams[s]) for s in PHASES]
    service = []
    for b in BUDGETS:
        _, elapsed, gaps = initial.trial(f"{wid}B{b}", b, 0, p["baseline_batches"] * b,
                                         p["initial_pause_ns"])
        service.append(median(elapsed))
        if b == 2:
            baseline = median(gaps)
    initial.done()
    policy = Replay(p, service)
    frozen = dict(id=wid, initial_sha256=source["initial_sha256"], service_ns=service,
                  gap_ns=baseline, epochs=[], genesis=[])
    predictions = dict(id=wid, epochs=[], genesis=[])
    for s in ("signals", "requests", "responses"):
        predictions[s + "_sha256"] = source[s + "_sha256"]
    for kind in ("epochs", "genesis"):
        for row in world[kind]:
            counts = row["jobs"] if kind == "epochs" else [row["jobs"]]
            tasks = [workload(world, n) for n in counts]
            choices = policy.call("forecast", baseline, [], tasks)["choices"]
            frozen[kind].append(dict(id=row["id"], choices=choices))

    epochs, candidates = [], []
    gap, previous = baseline, p["initial_pause_ns"]
    for i, epoch in enumerate(world["epochs"]):
        label = epoch["id"]
        pause = private["pauses_ns"][i]
        tasks = [workload(world, n) for n in epoch["jobs"]]
        view = signals.monitor(label + "M", pause)
        response = policy.call("track", gap, view, tasks)
        predictions["epochs"].append(dict(id=label, response=response))
        gap = response["gap_ns"]
        cases = []
        for k, task in enumerate(tasks):
            cases.append(dict(id=f"{label}H{k + 1}", charges=task["charges_ns"],
                              frozen=frozen["epochs"][i]["choices"][k]["recovery_ns"],
                              adaptive=response["choices"][k]["recovery_ns"],
                              forced=policy.point(task, median(view))["recovery_ns"]))
        epochs.append(dict(id=label, changed=pause != previous, pause=pause,
                           action=response["action"], cases=cases))
        previous = pause
    partial = signals.monitor(wid + "X", p["initial_pause_ns"])[:1]
    incomplete = policy.call("track", gap, partial, [workload(world, world["epochs"][-1]["jobs"][0])])
    predictions["incomplete"] = incomplete
    abstained = (incomplete["action"] == "abstain" and incomplete["gap_ns"] == gap and
                 incomplete["choices"] == [dict(budget=ABSTAIN, recovery_ns=None)])

    available = True
    for i, candidate in enumerate(world["genesis"]):
        label = candidate["id"]
        settings = private["genesis"][i]
        pause = settings["pause_ns"]
        task = workload(world, candidate["jobs"])
        sample = signals.monitor(label + "P", pause)
        pilot = policy.call("assess", baseline, sample[:1] if settings["masked"] else sample, [task])
        selected = available and pilot["action"] == "probe"
        fixed_select = i == 0
        probe = None
        if selected or fixed_select:
            probe = policy.call("assess", baseline, signals.monitor(label + "Q", pause), [task])
        if selected:
            available = False
        adaptive = (probe if selected else pilot)["choices"][0]
        fixed = (probe if fixed_select else pilot)["choices"][0]
        predictions["genesis"].append(dict(id=label, pilot=pilot, selected=selected, probe=probe,
                                           adaptive=adaptive, fixed=fixed))
        candidates.append(dict(id=label, masked=settings["masked"], selected=selected,
                               fixed_select=fixed_select, probe=probe is not None,
                               charges=task["charges_ns"], pilot=pilot["choices"][0]["budget"],
                               frozen=frozen["genesis"][i]["choices"][0]["recovery_ns"],
                               adaptive=adaptive["budget"], fixed=fixed["budget"]))
    signals.done()
    require(b"".join(policy.requests) == streams["requests"], f"{wid} request stream")
    require(b"".join(policy.responses) == streams["responses"], f"{wid} response stream")

    for i, epoch in enumerate(epochs):
        for k, case in enumerate(epoch["cases"]):
            count = world["epochs"][i]["jobs"][k]
            case["observed"] = holdout.reference(case["id"], 1, count, epoch["pause"], i + k)
    for i, c in enumerate(candidates):
        pause = private["genesis"][i]["pause_ns"]
        count = world["genesis"][i]["jobs"]
        c["observed"] = [holdout.reference(c["id"], r, count, pause, i + r - 1) for r in (1, 2)]
    holdout.done()
    reconstructed = dict(id=wid, epochs=epochs, incomplete=abstained, candidates=candidates)
    return source, frozen, predictions, reconstructed


def primary(worlds, margin, cost=5):
    stats = dict(changes=0, stable=0, detected=0, false_alarms=0, comparisons=0,
                 frozen_regret_ns=0, adaptive_regret_ns=0, observed_wins=[0, 0, 0],
                 observed_decisive=0, frozen_decisive=0, adaptive_decisive=0)
    controls = dict(incomplete_abstentions=0, stable_same_choices=0, forced_refits=0,
                    forced_regret_ns=0, adaptive_stable_regret_ns=0, forced_cost_ns=0)
    reversals = True
    rows = []
    for w in worlds:
        controls["incomplete_abstentions"] += int(w["incomplete"])
        epochs = []
        for epoch in w["epochs"]:
            changed, high = epoch["changed"], epoch["pause"] == 8_000_000
            destination = (4 if w["id"] in ("W01", "W03") else 3) if high else 2
            refit = epoch["action"] == "refit"
            stats["changes" if changed else "stable"] += 1
            stats["detected" if changed else "false_alarms"] += int(refit)
            cases = []
            reached, same = False, True
            for c in epoch["cases"]:
                charges = [x * cost // 5 for x in c["charges"]]
                raw = objectives(c["observed"], charges)
                frozen = objectives(c["frozen"], charges)
                winner = decision(raw, margin)
                f = decision(frozen, margin)
                a = decision(objectives(c["adaptive"], charges), margin)
                fb = execute(f, best(frozen))
                ab = execute(a, fb)
                fr, ar = regret(raw, fb), regret(raw, ab)
                cases.append(dict(id=c["id"], observed_ns=c["observed"], winner=winner, frozen=f,
                                  adaptive=a, frozen_executed=fb, adaptive_executed=ab,
                                  frozen_regret_ns=fr, adaptive_regret_ns=ar))
                stats["comparisons"] += 1
                stats["frozen_decisive"] += int(f != ABSTAIN)
                stats["adaptive_decisive"] += int(a != ABSTAIN)
                stats["frozen_regret_ns"] += fr
                stats["adaptive_regret_ns"] += ar
                if winner != ABSTAIN:
                    stats["observed_decisive"] += 1
                    stats["observed_wins"][winner - 2] += 1
                if winner == destination and (not high or winner != fb):
                    reached = True
                if not changed:
                    forced = decision(objectives(c["forced"], charges), margin)
                    forced_budget = execute(forced, fb)
                    same &= forced_budget == ab
                    controls["forced_regret_ns"] += regret(raw, forced_budget)
                    controls["adaptive_stable_regret_ns"] += ar
            if changed:
                reversals &= reached
            else:
                controls["stable_same_choices"] += int(same)
                controls["forced_refits"] += 1
                controls["forced_cost_ns"] += 2_000_000
            epochs.append(dict(id=epoch["id"], changed=changed, action=epoch["action"], cases=cases))
        rows.append(dict(id=w["id"], epochs=epochs))
    checks = dict(
        detection=10 * stats["detected"] >= 9 * stats["changes"],
        false_alarms=10 * stats["false_alarms"] <= stats["stable"],
        regret=(stats["frozen_regret_ns"] > 0 and
                10 * stats["adaptive_regret_ns"] <= 7 * stats["frozen_regret_ns"]),
        reversals=reversals and all(stats["observed_wins"]),
        incomplete=controls["incomplete_abstentions"] == 4,
        forced_refit=(controls["stable_same_choices"] >= 10 and
                      controls["forced_regret_ns"] + controls["forced_cost_ns"] >
                      controls["adaptive_stable_regret_ns"]))
    return stats, rows, controls, checks


def genesis(worlds, margin):
    g = dict(worlds=[], adaptive_probes=0, fixed_probes=0, union_probes=0, observed_decisive=0,
             adaptive_correct=0, fixed_correct=0, adaptive_regret_ns=0, fixed_regret_ns=0)
    balanced, selective, changed = True, True, False
    for w in worlds:
        rows = []
        counts = [0, 0]
        for c in w["candidates"]:
            paid = c["probe"]
            counts[0] += int(paid and c["selected"])
            counts[1] += int(paid and c["fixed_select"])
            g["union_probes"] += int(paid)
            selective &= c["selected"] == c["masked"]
            fallback = best(objectives(c["frozen"], c["charges"]))
            a = execute(c["adaptive"], fallback)
            f = execute(c["fixed"], fallback)
            if c["selected"] and a != execute(c["pilot"], fallback):
                changed = True
            observed = [objectives(vector, c["charges"]) for vector in c["observed"]]
            first, second = [decision(vector, margin) for vector in observed]
            reference = first if first == second else ABSTAIN
            if reference != ABSTAIN:
                g["observed_decisive"] += 1
                g["adaptive_correct"] += int(c["adaptive"] == reference)
                g["fixed_correct"] += int(c["fixed"] == reference)
            ar = sum(regret(vector, a) for vector in observed)
            fr = sum(regret(vector, f) for vector in observed)
            g["adaptive_regret_ns"] += ar
            g["fixed_regret_ns"] += fr
            rows.append(dict(id=c["id"], masked=c["masked"], selected=c["selected"],
                             reference=reference, adaptive=c["adaptive"], fixed=c["fixed"],
                             adaptive_executed=a, fixed_executed=f, adaptive_regret_ns=ar,
                             fixed_regret_ns=fr))
        balanced &= counts == [1, 1]
        g["adaptive_probes"] += counts[0]
        g["fixed_probes"] += counts[1]
        g["worlds"].append(dict(id=w["id"], candidates=rows))
    checks = dict(budget=(balanced and g["adaptive_probes"] == g["fixed_probes"] == 4
                          and g["union_probes"] <= 8),
                  selectivity=selective, reference=g["observed_decisive"] == 8 and changed,
                  accuracy=g["adaptive_correct"] >= 7 and g["adaptive_correct"] > g["fixed_correct"],
                  regret=(g["fixed_regret_ns"] > 0 and
                          10 * g["adaptive_regret_ns"] <= 7 * g["fixed_regret_ns"]))
    return dict(g, checks=checks, empirical_pass=all(checks.values()))


def score(problem_path, schedule_path, rid, root, checkpoint_path):
    require(re.fullmatch(r"sad-[0-9a-f]{14}", rid), "run ID")
    for path in (schedule_path, checkpoint_path):
        require(root.resolve() not in path.resolve().parents, "external file inside raw")
    problem_bytes = read(problem_path)
    require(sha(problem_bytes) == PROBLEM, "problem identity")
    p = decode(problem_bytes)
    directory(root, ["initial.json", "predictions.json", "run.json"] + [w["id"] for w in p["worlds"]])
    schedule_bytes = read(schedule_path)
    schedule = decode(schedule_bytes)
    check_schedule(p, schedule, rid)
    schedule_hash = sha(schedule_bytes)
    run_bytes = read(root / "run.json")
    run = decode(run_bytes)
    check_run(p, run, rid, schedule_hash)
    initial_bytes = read(root / "initial.json")
    prediction_bytes = read(root / "predictions.json")
    checkpoint = read(checkpoint_path)
    require(checkpoint == f"PREDICTIONS_SHA256 {sha(prediction_bytes)}\n".encode(), "checkpoint")
    source = dict(problem_sha256=PROBLEM, schedule_sha256=schedule_hash, run_sha256=sha(run_bytes),
                  initial_sha256=sha(initial_bytes), predictions_sha256=sha(prediction_bytes),
                  checkpoint_sha256=sha(checkpoint), worlds=[])
    initial = dict(header("initial", rid), worlds=[])
    predictions = dict(header("predictions", rid), schedule_sha256=schedule_hash,
                       initial_sha256=sha(initial_bytes), worlds=[])
    worlds = []
    for w, private, child in zip(p["worlds"], schedule["worlds"], run["worlds"]):
        receipts, frozen, predicted, rows = reconstruct(p, w, private, child, root / w["id"])
        source["worlds"].append(receipts)
        initial["worlds"].append(frozen)
        predictions["worlds"].append(predicted)
        worlds.append(rows)
    require(initial_bytes == encode(initial), "initial checkpoint reconstruction")
    require(prediction_bytes == encode(predictions), "predictions reconstruction")

    margin = p["tie_margin_ns"]
    stats, rows, controls, checks = primary(worlds, margin)
    scenarios = [("cost-80", margin, 4), ("cost-120", margin, 6),
                 ("margin-0", 0, 5), ("margin-4ms", 4_000_000, 5)]
    sensitivity = [dict(id=name, primary=primary(worlds, tie, cost)[0]) for name, tie, cost in scenarios]
    return dict(schema="subnetadaptive-score/1", run_id=rid, source=source, worlds=rows,
                primary=stats, controls=controls, sensitivity=sensitivity, genesis=genesis(worlds, margin),
                checks=checks, empirical_pass=all(checks.values()))


def main():
    if len(sys.argv) != 7:
        sys.exit("usage: score.py problem.json schedule.json RUN_ID RAW_DIR CHECKPOINT_FILE NEW_RESULT_FILE")
    problem, schedule, rid, root, checkpoint, output = sys.argv[1:]
    try:
        payload = encode(score(Path(problem), Path(schedule), rid, Path(root), Path(checkpoint)))
        with open(output, "xb") as result:
            result.write(payload)
    except Exception as exc:
        sys.exit(f"score rejected: {type(exc).__name__} {exc}")


if __name__ == "__main__":
    main()
