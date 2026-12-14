# SubNetAdaptation RC1 · private operator experiment

The question is whether a service should revise a batch-size choice when its between-batch pause changes. A second experiment asks which candidate workloads merit an extra timing probe. The frozen contract in ANCHOR.md calls the adaptation component SubNetAdaptive. Its schema names use that spelling.

## Operator workflow

Run once, on a lightly loaded Ubuntu host with KVM, Multipass, four available CPUs, at least 6 GiB free memory and 10 GiB disk space. Place the verified ZIP beside its fresh extraction in kit/ and run bash kit/start.sh with the independently retained ZIP SHA-256 as the only argument. No Docker or host sudo is needed. The runner creates one 4-vCPU Ubuntu 24.04 guest with 4 GiB RAM and an 8 GiB disk. It removes only the instance whose ownership and boot it verifies. The guest creates an isolated loopback network namespace shared by four processes. This is a single-VM test.

The operator generates the random schedule locally after package verification. The launcher commits its hash before provisioning. Only the harness receives the hidden settings. A policy subprocess receives timing summaries via a pipe. Separation relies on the frozen source and a trusted operator. It is not an adversarial sandbox or external time attestation. Keep the schedule private until measurement ends.

The background runner logs to runner.log. Ctrl+C stops only the watcher. Preserve all files even on failure. Return SubNetAdaptation-Return.tar.gz and the separately printed checksum line privately. Never rerun an eligible attempt to replace a poor result. If a VM remains, retain the folder for ownership review.

## Interpretation

Four world processes monitor six epochs each. Changes affect the real scheduled wait between batches. All 48 primary validation comparisons use fresh workers after the forecasts are committed. The experiment replays the hidden conditions in the validation phase. It tests a specific timing assumption under controlled operating changes. Synthetic charges and the 2 ms forced-refit penalty are separate from measured job times.

Conditional Genesis compares the observation-driven policy with always investigating the first candidate. Each gets four probe opportunities. Both can use the same measurement if they select the same candidate. All eight candidates receive fresh independent reference trials. Genesis is limited to creating and selecting short-lived worker experiments within a fixed vocabulary.

## Recovery

Engineering and Formal must independently replay the private return. Give Formal the raw records, original checkpoint, revealed schedule, problem and operator digest before comparing to Engineering. Use the AD10 CLI for the sealed first score. After that seal, run from the outer folder with separately verified digests and a fresh output directory.

```bash
python3 -IB kit/review.py SubNetAdaptation-rc1.zip KIT_SHA256 SubNetAdaptation-Return.tar.gz RETURN_SHA256 new-review
```

Retain the complete review, including private controls. Check the original logs and acquisition timeline alongside the automated result. The comparison and release decisions remain separate. Raw observations and the schedule do not belong in Git.

The accepted SubNetAutonomy v0.1.0 dossier (6c03f1586f52c0233a493b84958b6fb85151a7b12d2f9e4092de4c027dbb4f83) was replayed before implementation. The original guest.py remains unchanged.
