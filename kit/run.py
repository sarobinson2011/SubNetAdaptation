#!/usr/bin/env python3
"""Collect SubNetAdaptive and Genesis evidence in the prepared loopback namespace."""

from contextlib import contextmanager
import hashlib
import json
import multiprocessing as mp
from multiprocessing.connection import wait
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
from time import monotonic, monotonic_ns
from types import ModuleType


KIT = Path(__file__).resolve().parent
PROBLEM = "ad1fa0ea931d1e7032d07b465b49f551315d51982fdc85887a31c443e4de4825"
SETUP_TIMEOUT = 90
HOLDOUT_TIMEOUT = 350
POLICY_TIMEOUT = 10


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)
            + "\n").encode("utf-8")


def decode(data):
    obj = json.loads(data.decode("utf-8"))
    # A duplicate key, extra whitespace or different encoding cannot round-trip.
    require(encode(obj) == data, "noncanonical JSON")
    return obj


def fields(obj, keys):
    require(type(obj) is dict and set(obj) == set(keys.split()), "wrong object fields")


def rows(items, length):
    require(type(items) is list and len(items) == length, "wrong array shape")
    return items


def read_file(path):
    require(not path.is_symlink() and path.is_file(), "expected regular file")
    return path.read_bytes()


def commit(path, obj):
    with path.open("xb") as stream:
        stream.write(encode(obj))
    return sha(path.read_bytes())


def load_capture(plan):
    # Compile the pinned source itself, without consulting sys.path or a pyc file.
    path = KIT / "guest.py"
    source = read_file(path)
    require(sha(source) == plan["capture_sha256"], "capture digest mismatch")
    module = ModuleType("calibration_capture")
    module.__file__ = str(path)
    exec(compile(source, str(path), "exec"), module.__dict__)
    return module.capture


def validate_schedule(plan, schedule, run_id):
    fields(schedule, "schema run_id problem_sha256 nonce worlds")
    require(schedule["schema"] == "subnetadaptive-schedule/1"
            and schedule["run_id"] == run_id and schedule["problem_sha256"] == PROBLEM
            and type(schedule["nonce"]) is str and re.fullmatch("[0-9a-f]{64}", schedule["nonce"]),
            "invalid schedule header")
    levels = plan["pause_levels_ns"]
    masked = [[], []]
    complete = []
    for public, private in zip(plan["worlds"], rows(schedule["worlds"], 4)):
        fields(private, "id pauses_ns genesis")
        require(private["id"] == public["id"], "incorrect world order")
        previous = plan["initial_pause_ns"]
        switches = 0
        for pause in rows(private["pauses_ns"], len(public["epochs"])):
            require(type(pause) is int and pause in levels, "invalid epoch pause")
            switches += pause != previous
            previous = pause
        require(switches == 3, "wrong switch count")
        candidates = rows(private["genesis"], 2)
        for index, candidate in enumerate(candidates):
            fields(candidate, "id pause_ns masked")
            pause = candidate["pause_ns"]
            require(candidate["id"] == public["genesis"][index]["id"]
                    and type(candidate["masked"]) is bool and type(pause) is int
                    and pause in levels, "invalid candidate")
            (masked[index] if candidate["masked"] else complete).append(pause)
        require(sum(c["masked"] for c in candidates) == 1, "wrong mask count")
    require(all(sorted(group) == levels for group in masked)
            and sorted(complete) == sorted(levels * 2), "unbalanced candidates")


def check_response(reply, request):
    fields(reply, "action gap_ns interval_ns choices")
    mode = request["mode"]
    complete = len(request["gaps_ns"]) == 5
    allowed = {"forecast": ("forecast",), "assess": ("certain", "probe"),
               "track": ("refit", "steady") if complete else ("abstain",)}
    action = reply["action"]
    require(action in allowed[mode], "invalid detector action")
    gap, interval = reply["gap_ns"], reply["interval_ns"]
    require((gap is None if action == "probe" else type(gap) is int and gap >= 0),
            "invalid detector estimate")
    if mode == "assess" or complete:
        low, high = rows(interval, 2)
        require(type(low) is int and type(high) is int and 0 <= low <= high,
                "invalid detector interval")
    else:
        require(interval is None, "unexpected detector interval")
    for choice in rows(reply["choices"], len(request["workloads"])):
        fields(choice, "recovery_ns budget")
        budget, recovery = choice["budget"], choice["recovery_ns"]
        if action in ("abstain", "probe"):
            require(budget == "ABSTAIN" and recovery is None, "invalid abstention")
        else:
            require(budget == "ABSTAIN" or (type(budget) is int and budget in (2, 3, 4)),
                    "invalid decision")
            require(all(type(n) is int and n > 0 for n in rows(recovery, 3)),
                    "invalid recovery vector")


def read_response(stream):
    deadline = monotonic() + POLICY_TIMEOUT
    data = bytearray()
    while not data.endswith(b"\n"):
        if not select.select([stream], [], [], max(0, deadline - monotonic()))[0]:
            raise TimeoutError("detector response timed out")
        chunk = os.read(stream.fileno(), 4096)
        require(chunk and len(data) + len(chunk) <= 8192, "missing or oversized detector reply")
        data.extend(chunk)
    return bytes(data)


@contextmanager
def detector(folder, plan, spec):
    # One fresh exec per world. Only the requests below enter the detector pipe.
    with (folder / "requests.jsonl").open("xb") as requests, \
            (folder / "responses.jsonl").open("xb") as responses, \
            subprocess.Popen([sys.executable, "-IB", "policy.py"], cwd=KIT, env={},
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             close_fds=True, bufsize=0) as proc:
        def ask(mode, services, established, gaps, counts):
            workloads = [dict(jobs=n, charges_ns=[n * c for c in spec["charge_per_job_ns"]])
                         for n in counts]
            request = dict(mode=mode, service_ns=services, established_gap_ns=established,
                           gaps_ns=gaps, workloads=workloads, tie_margin_ns=plan["tie_margin_ns"],
                           change_threshold_ns=plan["change_threshold_ns"],
                           pause_upper_ns=plan["pause_upper_ns"])
            line = encode(request)
            require(proc.stdin.write(line) == len(line), "short detector write")
            requests.write(line)
            requests.flush()
            answer = read_response(proc.stdout)
            responses.write(answer)
            responses.flush()
            reply = decode(answer)
            check_response(reply, request)
            return reply

        try:
            yield ask
            proc.stdin.close()
            require(proc.wait(timeout=POLICY_TIMEOUT) == 0 and proc.stdout.read(1) == b"",
                    "detector exit or trailing output")
        finally:
            if proc.poll() is None:
                proc.kill()


def median(values):
    return sorted(values)[(len(values) - 1) // 2]


def measurements(data):
    record = decode(data)
    budget, jobs = record["budget"], record["jobs"]
    starts = [j["start_ns"] for j in jobs[::budget]]
    ends = [j["finish_ns"] for j in jobs[budget - 1::budget]]
    services = [end - start for end, start in zip(ends, starts)]
    gaps = [start - end for start, end in zip(starts[1:], ends)]
    return median(services), gaps


def initial(folder, plan, spec, trial, ask):
    name = spec["id"]
    path = folder / "initial.jsonl"
    services = []
    with path.open("xb") as stream:
        for budget in plan["budgets"]:
            data = trial(stream, f"{name}B{budget}", budget, 0,
                         budget * plan["baseline_batches"], plan["initial_pause_ns"])
            service, gaps = measurements(data)
            services.append(service)
            if budget == 2:
                baseline = median(gaps)

    def forecast(item, counts):
        answer = ask("forecast", services, baseline, [], counts)
        return dict(id=item["id"], choices=answer["choices"])

    return dict(id=name, initial_sha256=sha(path.read_bytes()), service_ns=services,
                gap_ns=baseline, epochs=[forecast(e, e["jobs"]) for e in spec["epochs"]],
                genesis=[forecast(c, [c["jobs"]]) for c in spec["genesis"]])


def signals(folder, plan, spec, private, trial, ask, frozen):
    baseline, services = frozen["gap_ns"], frozen["service_ns"]
    estimate = baseline
    epochs, genesis = [], []

    with (folder / "signals.jsonl").open("xb") as stream:
        def monitor(name, pause):
            data = trial(stream, name, 2, 0, 2 * plan["monitor_batches"], pause)
            return measurements(data)[1]

        for epoch, pause in zip(spec["epochs"], private["pauses_ns"]):
            gaps = monitor(epoch["id"] + "M", pause)
            reply = ask("track", services, estimate, gaps, epoch["jobs"])
            epochs.append(dict(id=epoch["id"], response=reply))
            estimate = reply["gap_ns"]

        control = monitor(spec["id"] + "X", plan["initial_pause_ns"])
        incomplete = ask("track", services, estimate, control[:1], spec["epochs"][-1]["jobs"][:1])

        available = True
        for index, candidate in enumerate(spec["genesis"]):
            hidden = private["genesis"][index]
            name, counts = candidate["id"], [candidate["jobs"]]
            gaps = monitor(name + "P", hidden["pause_ns"])
            pilot = ask("assess", services, baseline, gaps[:1] if hidden["masked"] else gaps, counts)
            selected = available and pilot["action"] == "probe"
            fixed = index == 0
            if selected:
                available = False
            probe = None
            if selected or fixed:
                fresh = monitor(name + "Q", hidden["pause_ns"])
                probe = ask("assess", services, baseline, fresh, counts)
            genesis.append(dict(id=name, pilot=pilot, selected=selected, probe=probe,
                                adaptive=(probe if selected else pilot)["choices"][0],
                                fixed=(probe if fixed else pilot)["choices"][0]))
    return dict(id=spec["id"], epochs=epochs, incomplete=incomplete, genesis=genesis)


def holdout(folder, plan, spec, private, trial):
    budgets = plan["budgets"]
    with (folder / "holdout.jsonl").open("xb") as stream:
        def triplet(name, repeat, count, pause, shift):
            offset = shift % len(budgets)
            for budget in budgets[offset:] + budgets[:offset]:
                trial(stream, name, budget, repeat, count, pause)

        for i, epoch in enumerate(spec["epochs"]):
            for k, count in enumerate(epoch["jobs"]):
                triplet(epoch["id"] + f"H{k + 1}", 1, count, private["pauses_ns"][i], i + k)
        for i, candidate in enumerate(spec["genesis"]):
            for repeat in (1, 2):
                triplet(candidate["id"], repeat, candidate["jobs"],
                        private["genesis"][i]["pause_ns"], i + repeat - 1)


def world(plan, spec, private, folder, capture, report, gates, aborted):
    started = monotonic_ns()
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    os.setsid()  # Keep the world's detector and HTTP workers in its cleanup group.
    folder.mkdir(mode=0o700)

    def release(phase):
        if not gates[phase].wait(SETUP_TIMEOUT) or aborted.is_set():
            raise RuntimeError(f"{phase} barrier failed")
        return monotonic_ns()

    def trial(stream, name, budget, repeat, count, pause):
        if aborted.is_set():
            raise RuntimeError("controller aborted")
        settings = dict(interruption_ns=plan["interruption_ns"],
                        pbkdf2_iterations=plan["pbkdf2_iterations"], batch_pause_ns=pause)
        data = capture(settings, name, budget, repeat, count)
        stream.write(data)
        stream.flush()
        return data

    with report:
        with detector(folder, plan, spec) as ask:
            report.send(("ready", dict(pid=os.getpid(), ppid=os.getppid(), started_ns=started,
                                       ready_ns=monotonic_ns()), None))
            begin = release("startup")
            frozen = initial(folder, plan, spec, trial, ask)
            report.send(("initial", dict(initial_started_ns=begin,
                                         initial_done_ns=monotonic_ns()), frozen))
            begin = release("signals")
            decisions = signals(folder, plan, spec, private, trial, ask, frozen)
        for name in ("signals", "requests", "responses"):
            decisions[name + "_sha256"] = sha((folder / (name + ".jsonl")).read_bytes())
        report.send(("signals", dict(signals_started_ns=begin,
                                     signals_done_ns=monotonic_ns()), decisions))
        begin = release("holdout")
        holdout(folder, plan, spec, private, trial)
        report.send(("finished", dict(holdout_started_ns=begin, holdout_done_ns=monotonic_ns(),
                                      ended_ns=monotonic_ns()), None))


def collect(children, phase, timeout=SETUP_TIMEOUT):
    deadline = monotonic() + timeout
    pending = {reader: (proc, row) for proc, reader, row in children}
    messages = {}
    while pending:
        ready = wait(pending, max(0, deadline - monotonic()))
        if not ready:
            raise TimeoutError(f"timeout waiting for {phase}")
        for reader in ready:
            proc, row = pending.pop(reader)
            try:
                label, timing, message = reader.recv()
            except EOFError as error:
                raise RuntimeError(f"{row['id']} exited before {phase}") from error
            require(label == phase, "out-of-order world report")
            row.update(timing)
            require(row["pid"] == proc.pid and row["ppid"] == os.getpid(),
                    "unexpected child identity")
            messages[row["id"]] = message
    return [messages[row["id"]] for _, _, row in children]


def join(children, timeout):
    deadline = monotonic() + timeout
    for proc, _, row in children:
        proc.join(max(0, deadline - monotonic()))
        row["exitcode"] = proc.exitcode


def run(plan, schedule, schedule_sha, raw, capture):
    ctx = mp.get_context("fork")
    gates = {name: ctx.Event() for name in ("startup", "signals", "holdout")}
    aborted = ctx.Event()
    children = []
    identity = dict(run_id=schedule["run_id"], problem_sha256=PROBLEM)
    receipt = dict(schema="subnetadaptive-run/1", **identity, schedule_sha256=schedule_sha,
                   controller_pid=os.getpid(), worlds=[])

    def release(name):
        receipt[name + "_release_ns"] = monotonic_ns()
        gates[name].set()

    try:
        for spec, private in zip(plan["worlds"], schedule["worlds"]):
            row = dict(id=spec["id"])
            reader, writer = ctx.Pipe(duplex=False)
            proc = ctx.Process(name=spec["id"], target=world,
                               args=(plan, spec, private, raw / spec["id"], capture,
                                     writer, gates, aborted))
            proc.start()
            writer.close()
            children.append((proc, reader, row))
            receipt["worlds"].append(row)

        collect(children, "ready")
        release("startup")
        frozen = collect(children, "initial")
        initial_sha = commit(raw / "initial.json", dict(schema="subnetadaptive-initial/1",
                                                        **identity, worlds=frozen))
        receipt["initial_committed_ns"] = monotonic_ns()
        release("signals")
        predictions = collect(children, "signals")
        digest = commit(raw / "predictions.json",
                        dict(schema="subnetadaptive-predictions/1", **identity,
                             schedule_sha256=schedule_sha, initial_sha256=initial_sha,
                             worlds=predictions))
        print("PREDICTIONS_SHA256", digest, flush=True)
        receipt["predictions_flushed_ns"] = monotonic_ns()
        release("holdout")
        collect(children, "finished", HOLDOUT_TIMEOUT)
        join(children, 10)
        require(all(row["exitcode"] == 0 for row in receipt["worlds"]), "world exit failure")
        commit(raw / "run.json", receipt)
    except BaseException:
        aborted.set()
        for gate in gates.values():
            gate.set()
        join(children, 35)  # Allow an in-flight HTTP trial to finish and reap its service.
        for proc, _, _ in children:
            if proc.is_alive():
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    proc.kill()
        join(children, 5)
        print("Incomplete run", json.dumps(receipt, sort_keys=True), file=sys.stderr)
        raise
    finally:
        for proc, reader, _ in children:
            reader.close()
            if not proc.is_alive():
                proc.close()


def stop(signum, frame):
    raise SystemExit(128 + signum)


def main(problem, schedule_path, run_id, raw):
    os.umask(0o077)
    require(os.getuid() != 0 and os.geteuid() == os.getuid(), "use an unprivileged account")
    require(re.fullmatch("sad-[0-9a-f]{14}", run_id), "invalid run ID")
    data = read_file(problem)
    require(sha(data) == PROBLEM, "problem digest mismatch")
    plan = decode(data)
    capture = load_capture(plan)
    policy = read_file(KIT / "policy.py")
    schedule_data = read_file(schedule_path)
    schedule = decode(schedule_data)
    validate_schedule(plan, schedule, run_id)
    raw.mkdir(mode=0o700, parents=True, exist_ok=True)
    if raw.is_symlink() or any(raw.iterdir()):
        raise FileExistsError("use a fresh or empty raw directory")
    signal.signal(signal.SIGTERM, stop)
    run(plan, schedule, sha(schedule_data), raw, capture)
    require(read_file(KIT / "policy.py") == policy
            and sha(read_file(KIT / "guest.py")) == plan["capture_sha256"]
            and read_file(problem) == data and read_file(schedule_path) == schedule_data,
            "input changed during acquisition")


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit("usage: python3 -IB run.py problem.json schedule.json RUN_ID RAW_DIR")
    main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4]))
