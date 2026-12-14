# SubNetAdaptation

Can a service tell when to revise a batch decision and which workload to measure next?

A private, single-VM Ubuntu experiment. Four concurrent workloads share one kernel. The adaptive policy detected 12 of 12 changes with no false alarms in 12 stable periods. It chose the lowest measured cost in 47 of 48 comparisons. With four probes each, bounded SubNetGenesis matched 8 of 8 independent labels against 6 of 8 for a fixed rule.

This result covers one hidden schedule, synthetic charges and a choice between two predefined probes per workload. Two earlier development rehearsals missed the reversal criterion. Generalisation remains open.

## Rebuild the qualified package

Run `python3 -IB build.py SubNetAdaptation-rc1.zip` from the repository root. Expected SHA-256 is `3596c3531370b1dd1fc284426be71b5cf026bec23b06dbeaa83b66fc1ada93ed`.

See [frozen criteria](kit/ANCHOR.md) and [operator and replay instructions](kit/README.md). The private evidence archive is held separately.
