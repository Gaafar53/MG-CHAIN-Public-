# MG-SWARM AI v0.2 — Read-only trend analysis

## Scope

Version 0.2 adds a bounded, deterministic analyzer for historical inspection
snapshots. It reports average and peak connection utilization, health-state
counts, health transitions, and a coarse connection trend.

## Safety boundary

- The analyzer consumes snapshots supplied by the caller.
- It does not connect to nodes, open sockets, or execute commands.
- It does not modify runtime state, consensus, peer configuration, keys, or
  token issuance.
- Its output is advisory telemetry, not a security verdict or proof of attack.
- History is limited to 1,000 snapshots per analysis.

## Trend rule

The first and last connection ratios are compared. A difference greater than
0.05 is reported as RISING or FALLING; otherwise the result is STABLE.
Empty history returns UNKNOWN.

## Tests

Run:

```bash
python -m unittest -v tests.test_mg_chain_swarm_analyzer
```
