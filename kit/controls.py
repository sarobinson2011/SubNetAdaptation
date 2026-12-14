"""AD11 paired rejection tests. Run only after the first scores are sealed.

Each invocation owns a fresh, private NEW_RESULT_FILE.d directory. Keep that
directory with the result. It contains exact inputs, including the schedule.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SCORERS = ("formal.py", "score.py")
PROBLEM = "ad1fa0ea931d1e7032d07b465b49f551315d51982fdc85887a31c443e4de4825"
RUN = "raw/run.json"
PRED = "raw/predictions.json"
CHECKPOINT = "checkpoint.txt"
SCHEDULE = "schedule.json"
HOLDOUT = "raw/W01/holdout.jsonl"
RESPONSES = "raw/W01/responses.jsonl"


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)
            + "\n").encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def hashes(files):
    return {key: sha(data) for key, data in files.items()}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def snapshot(problem, schedule, raw, checkpoint):
    paths = {"problem.json": problem, SCHEDULE: schedule, CHECKPOINT: checkpoint}
    require(raw.is_dir() and not raw.is_symlink(), "expected a plain raw directory")
    for path in sorted(raw.rglob("*")):
        require(not path.is_symlink(), "symlinks in raw")
        if not path.is_dir():
            paths["raw/" + path.relative_to(raw).as_posix()] = path
    require(all(p.is_file() and not p.is_symlink() for p in paths.values()),
            "expected regular input files")
    inputs = {key: path.read_bytes() for key, path in paths.items()}
    require(sha(inputs["problem.json"]) == PROBLEM, "wrong problem")
    worlds = json.loads(inputs["problem.json"])["worlds"]
    expected = {"run.json", "initial.json", "predictions.json"}
    for world in worlds:
        expected.add(world["id"])
        for stem in ("initial", "signals", "requests", "responses", "holdout"):
            expected.add(world["id"] + "/" + stem + ".jsonl")
    require({p.relative_to(raw).as_posix() for p in raw.rglob("*")} == expected,
            "unexpected raw layout")
    return inputs


def bind_predictions(files, predictions):
    files[PRED] = canonical(predictions)
    files[CHECKPOINT] = ("PREDICTIONS_SHA256 " + sha(files[PRED]) + "\n").encode()


def checkpoint_digit(files):
    line = files[CHECKPOINT]
    require(re.fullmatch(rb"PREDICTIONS_SHA256 [0-9a-f]{64}\n", line), "bad checkpoint")
    files[CHECKPOINT] = line[:-2] + (b"1" if line[-2:-1] == b"0" else b"0") + b"\n"
    return "Replace the last digest digit in the external checkpoint only."


def prediction_field(files):
    pred = json.loads(files[PRED])
    pred["worlds"][0]["epochs"][0]["response"]["gap_ns"] += 1
    bind_predictions(files, pred)
    return "Increment W01E01 predicted gap by 1 ns and refresh the checkpoint."


def missing_holdout(files):
    first, rest = files[HOLDOUT].split(b"\n", 1)
    require(json.loads(first)["id"] == "W01E01H1", "expected first primary trial")
    files[HOLDOUT] = rest
    return "Remove the first primary W01E01H1 holdout line in W01."


def swapped_jobs(files):
    first, rest = files[HOLDOUT].split(b"\n", 1)
    trial = json.loads(first)
    jobs = trial["jobs"]
    jobs[0], jobs[1] = jobs[1], jobs[0]
    files[HOLDOUT] = canonical(trial) + rest
    return "Exchange the first two whole jobs in the first W01E01H1 holdout."


def conflicting_pause(files):
    schedule = json.loads(files[SCHEDULE])
    # Prefer a single change preserving all three switches. A world with
    # just one isolated low epoch need not admit such a change.
    candidates = []
    low, high = 2_000_000, 8_000_000
    for world in schedule["worlds"]:
        wid = world["id"]
        monitors = files[f"raw/{wid}/signals.jsonl"].splitlines()
        pauses = world["pauses_ns"]
        for i, pause in enumerate(pauses):
            if pause != low:
                continue
            trial = json.loads(monitors[i])
            jobs = trial["jobs"]
            gap = min(jobs[j]["start_ns"] - jobs[j-1]["finish_ns"]
                      for j in range(2, len(jobs), 2))
            if gap < high:
                changed = [low] + pauses.copy()
                changed[i+1] = high
                switches = sum(a != b for a, b in zip(changed, changed[1:]))
                candidates.append((switches, pauses, i, trial["id"], gap))
    require(candidates, "no low-pause monitor contradicts the higher pause")
    switches, pauses, i, monitor, gap = max(candidates, key=lambda c: c[0] == 3)
    pauses[i] = high
    files[SCHEDULE] = canonical(schedule)
    run = json.loads(files[RUN])
    pred = json.loads(files[PRED])
    run["schedule_sha256"] = pred["schedule_sha256"] = sha(files[SCHEDULE])
    files[RUN] = canonical(run)
    bind_predictions(files, pred)
    return (f"Increase the pause for {monitor} from 2 ms to 8 ms despite a {gap} ns gap. "
            f"The affected world now has {switches} switches. Refresh both schedule "
            "bindings and the external checkpoint.")


def early_holdout(files):
    run = json.loads(files[RUN])
    run["worlds"][0]["holdout_started_ns"] = run["predictions_flushed_ns"] - 1
    files[RUN] = canonical(run)
    return "Place W01 holdout start 1 ns before the prediction checkpoint flush."


def forged_response(files):
    rows = files[RESPONSES].splitlines(keepends=True)
    response = json.loads(rows[8])
    pred = json.loads(files[PRED])
    world = pred["worlds"][0]
    epoch = world["epochs"][0]
    require(epoch["response"] == response, "unexpected detector binding")
    response["choices"][0]["recovery_ns"][0] += 1
    rows[8] = canonical(response)
    files[RESPONSES] = b"".join(rows)
    epoch["response"] = response
    world["responses_sha256"] = sha(files[RESPONSES])
    bind_predictions(files, pred)
    return ("Increment W01E01 first horizon budget 2 recovery by 1 ns on response "
            "line 9. Refresh its mirrored prediction, responses hash and checkpoint.")


MUTATIONS = (checkpoint_digit, prediction_field, missing_holdout, swapped_jobs,
             conflicting_pause, early_holdout, forged_response)


def accepts_incomplete(data, run_id):
    try:
        score = json.loads(data)
        return (canonical(score) == data and score["schema"] == "subnetadaptive-score/1"
                and score["run_id"] == run_id
                and score["controls"]["incomplete_abstentions"] == 4
                and score["checks"]["incomplete"] is True)
    except (ValueError, KeyError, TypeError):
        return False


def exercise(case, inputs, run_id, intact):
    case.mkdir()
    for name, data in inputs.items():
        path = case / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(data)
    digests = hashes(inputs)
    outcomes = []
    for scorer in SCORERS:
        result = case / (Path(scorer).stem + ".json")
        command = [sys.executable, "-IB", str(HERE / scorer), str(case / "problem.json"),
                   str(case / SCHEDULE), run_id, str(case / "raw"),
                   str(case / CHECKPOINT), str(result)]
        require(not os.path.lexists(result), "preexisting score path")
        proc = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True)
        exists = os.path.lexists(result)
        data = result.read_bytes() if exists and result.is_file() and not result.is_symlink() else None
        if intact:
            ok = proc.returncode == 0 and data is not None and accepts_incomplete(data, run_id)
        else:
            ok = proc.returncode > 0 and not exists
        unchanged = all(sha((case / key).read_bytes()) == digest for key, digest in digests.items())
        outcomes.append({"scorer": scorer, "command": command, "exit_status": proc.returncode,
                         "score_exists": exists, "score_sha256": sha(data) if data is not None else None,
                         "stdout_sha256": sha(proc.stdout), "stderr_sha256": sha(proc.stderr),
                         "inputs_unchanged": unchanged, "pass": ok and unchanged})
        require(unchanged, "scorer modified case inputs")
    passed = all(o["pass"] for o in outcomes)
    if intact:
        passed = passed and outcomes[0]["score_sha256"] == outcomes[1]["score_sha256"]
    return {"id": case.name, "inputs_sha256": digests, "outcomes": outcomes, "pass": passed}


def main(argv):
    os.umask(0o077)
    problem, schedule, run_id, raw, checkpoint, destination = argv
    require(re.fullmatch("sad-[0-9a-f]{14}", run_id), "invalid run ID")
    result = Path(destination).absolute()
    require(not os.path.lexists(result), "existing controls result")
    require(not result.resolve().is_relative_to(Path(raw).resolve()), "output inside raw")
    work = result.with_name(result.name + ".d")
    inputs = (Path(problem), Path(schedule), Path(raw), Path(checkpoint))
    original = snapshot(*inputs)
    pristine = hashes(original)
    scripts = {name: sha((HERE / name).read_bytes()) for name in (*SCORERS, "controls.py")}
    work.mkdir()
    intact = exercise(work / "intact", original, run_id, True)
    cases = []
    if intact["pass"]:
        for mutate in MUTATIONS:
            # Only byte strings are shared. Each edit starts from the intact snapshot.
            files = original.copy()
            description = mutate(files)
            case = exercise(work / mutate.__name__, files, run_id, False)
            case["description"] = description
            case["changed_files"] = sorted(name for name in files if files[name] != original[name])
            require(case["changed_files"], "ineffective mutation")
            cases.append(case)
    unchanged = (hashes(snapshot(*inputs)) == pristine and
                 all(sha((HERE / key).read_bytes()) == digest for key, digest in scripts.items()))
    passed = intact["pass"] and unchanged and len(cases) == 7 and all(c["pass"] for c in cases)
    report = {"schema": "subnetadaptive-controls/1", "run_id": run_id,
              "scripts_sha256": scripts, "evidence_directory": work.name, "intact": intact,
              "negative_controls": cases, "sources_unchanged": unchanged, "pass": passed}
    with result.open("xb") as output:
        output.write(canonical(report))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
