# Measurement 0001: M1 record-only overhead (NFR-2) and step-gap data (FR-17)

- Status: measured 2026-07-13 on the reference box.
  One supplementary input (a real agent-session gap trace) remains pending and is named in section 4.3.
- Governs: the evidence base for closing OQ-5 (the NFR-2 overhead budget) and for fixing the step-coalescing window (the last open design parameter, `design/README.md` table).
- Cites: NFR-2, FR-17, SPEC.md section 10 item 4, section 11 OQ-5, ADR-0006, ADR-0011.
- Method recorded before any number, per the project's evidence discipline (spec section 10: overhead numbers are measured with a stated method, kernel, and architecture).

This document reports what M1's record-only supervision costs, measured, not estimated.
It does not choose the budget.
The operator made the NFR-2 budget and coalescing window decisions from this data and recorded them in the spec and design docs, which cite this file.

## 1. What is measured

Three things, each with its own method:

1. Per-syscall-class added latency (micro): the p50/p90/p99 cost that the notify round-trip plus recording adds to each mediated syscall class.
   A tight-loop microbenchmark, run bare and under `leash run --`, isolates it.
2. End-to-end wall-clock delta (macro): a reproducible file-heavy scripted workload, timed with Leash on and off.
3. Inter-mutating-event gap distribution (gaps): mined from real traces, this is the data that the coalescing-window decision needs.
   The window must sit above the intra-burst gap cluster and below the inter-burst cluster (snapshot.md section 1: a boundary must never fall inside a burst).

## 2. Harness

All three live in `benches/overhead.rs` (`cargo bench --bench overhead`, custom `harness = false` main, with a Linux-only body and a no-op elsewhere).
CI does not run benches, and timing numbers never gate CI.

### 2.1 Micro method

The bench binary re-execs itself as a child that loops one syscall class N times.
The child times each iteration with `CLOCK_MONOTONIC` inside the child, so the measurement excludes leash startup and teardown.
The classes match the mediated surface as of M1:

| class | loop body | N per rep |
|---|---|---|
| `open_read` | `openat(O_RDONLY)` + `close` on a pre-created file | 10000 |
| `open_write` | `openat(O_WRONLY\|O_CREAT)` + `close` | 10000 |
| `mutate` | `rename` A to B, B to A | 10000 |
| `exec` | fork + exec `/bin/true` + wait | 500 |

Each class runs bare and under `leash run --`, 3 repetitions each, with the warmup prefix discarded.
The report gives p50/p90/p99/min/max per distribution, bare and leash side by side.
The added latency is the difference of the distributions, but the report gives both.

The harness enforces these validity gates before it trusts a number:

- Trap completeness: after each leash rep, the harness parses `trace.jsonl` and requires the event count for the class to match N.
  If leash did not trap every iteration, the rep is void.
- Self-check: a bare-vs-bare run must show a delta indistinguishable from noise before anyone reads any leash number.

### 2.2 Macro method

`benches/workloads/macro.sh` is offline and deterministic.
It materializes a source tree via `git archive HEAD` of this repository and runs a recursive read and grep pass.
It then performs a scripted series of file creates, edits, and renames that simulates an agent editing session, then `git init && git add -A && git commit`.
The harness measures wall-clock around the whole script, `leash run -- sh macro.sh` vs bare, in 5 alternating repetitions.
The report gives the median and spread.

A real agent session (`leash run -- <agent> <small task>`) on the reference box is a supplementary, labeled-anecdotal data point.
It is not reproducible, so the report gives it separately.
Its trace is a primary input to the gap analysis.

### 2.3 Gap method

`cargo bench --bench overhead -- gaps <trace.jsonl>` filters events to the mutating set that snapshot.md section 1 defines.
That set is open-for-write plus the mutation family: create, rename, unlink, mkdir, link, symlink, truncate.
The command computes the distribution of consecutive inter-event gaps and reports a histogram plus percentiles per trace.
Inputs are the macro-workload trace and at least one real agent-session trace.

Known resolution limit: `Event.ts` is unix-epoch milliseconds (trace.md section 2), so sub-millisecond intra-burst gaps collapse to 0-1 ms.
That is sufficient to place a window in the tens-of-milliseconds-to-seconds range.
Only if the intra-burst and inter-burst clusters turn out inseparable at millisecond granularity would a trace-schema resolution bump be considered, as its own change-controlled item, not preemptively.

## 3. Environment

A number without its environment is meaningless.
All results in section 4 come from:

- Box: DigitalOcean KVM droplet "leash" (the reference VPS), 2 vCPU DO-Premium-Intel @ 2.0 GHz, 3.8 GiB RAM, x86-64
- OS / kernel: Ubuntu 24.04.4 LTS, Linux 6.8.0-124-generic
- Leash commit: 3503baf, plus one harness-only fix (drop the `--bench` flag cargo passes to custom-main bench targets before positional arg parsing, with no effect on what is measured)
- Rust toolchain: rustc 1.97.0, bench profile (optimized)
- Reproduction: `cargo bench --bench overhead -- micro`, `cargo bench --bench overhead -- macro benches/workloads/macro.sh`, and for gaps a traced run (`leash run --unattended --state-dir <dir> -- sh benches/workloads/macro.sh <work>`) followed by `cargo bench --bench overhead -- gaps <trace.jsonl>`
- Measured 2026-07-13.
  The box is a shared-tenancy 2 vCPU cloud instance.
  The bare-vs-bare self-check delta was -154 ns p50 (noise floor), small against every leash delta below.

## 4. Results

### 4.1 Micro: per-class latency (bare vs leash), ns

The table shows 3 reps per cell, medians of per-rep quantiles, with warmup discarded.
Every leash rep passed the trap-completeness gate (zero voids).

| class | bare p50 | leash p50 | added p50 | bare p99 | leash p99 | added p99 |
|---|---|---|---|---|---|---|
| open_read | 1596 | 35144 | 33548 | 3113 | 63183 | 60070 |
| open_write | 1832 | 32555 | 30723 | 3321 | 59280 | 55959 |
| mutate (2 renames) | 11416 | 86209 | 74793 | 23540 | 139641 | 116101 |
| exec (/bin/true) | 639287 | 1148502 | 509215 | 885874 | 1660894 | 775020 |

Record-only supervision adds roughly 31-34 us p50 per trapped filesystem syscall (56-60 us p99), about 37 us per rename, and about 0.5 ms p50 per exec.
An exec traps several syscalls: the execve itself plus the new image's opens.

### 4.2 Macro: wall-clock delta

The workload is `benches/workloads/macro.sh`: materialize the tracked tree, a recursive read pass, 200 create/append/rename triplets, and git init + add + commit.
The run used 5 alternating reps, with a fresh workdir each:

- bare: median 429 ms, spread 77 ms (404-481)
- leash: median 1054 ms, spread 326 ms (955-1281)
- delta: +625 ms at the median, a 2.46x factor

This workload is deliberately syscall-dense (about 10800 mediated events in about one second of bare runtime).
It is the worst case, not the typical agent profile.
In a typical agent session, model inference dominates wall-clock, and the same per-syscall cost amortizes to noise.
The report gives the factor as measured, and it claims nothing about typical sessions.

### 4.3 Gap distributions

From the traced macro run (10771 events, 1981 mutating events, 1980 consecutive gaps):

- gap ms: min 0, p50 0, p90 2, p99 3, max 10
- histogram (inclusive upper bound in ms -> count): <=0: 1556, <=1: 214, <=2: 134, <=5: 74, <=10: 2

The intra-burst cluster on a continuous write workload sits entirely at or below 10 ms, even on a loaded 2 vCPU box.
The trace's ms timestamp resolution resolves it comfortably, so no schema resolution bump is needed.
The inter-burst side (agent think time between tool calls) is not in this trace, because no agent CLI exists on the reference box yet.
That input is named pending.
Model inference latency bounds it below at hundreds of milliseconds in practice, so the clusters cannot overlap unless a window is chosen inside 10-100 ms.

## 5. Candidate ranges and decision handoff

This section lists what the data supports, for the operator to choose from.
SPEC.md closes OQ-5 with the choice, and snapshot.md section 1 plus the design README table record the window, citing this document.

- NFR-2 per-syscall budget: measured 31-37 us p50 added per mediated fs syscall.
  A budget of at most 50 us p50 / 200 us p99 added per mediated filesystem syscall on the reference environment holds today, with headroom for the enforce-mode policy engine.
  Exec at at most 2 ms p50 likewise holds.
- NFR-2 end-to-end: the honest worst-case factor is about 2.5x on a syscall-dense scripted workload.
  A budget of at most 3x wall-clock on the syscall-dense worst case is defensible now.
  A typical-agent-session target should wait for a real agent trace rather than be guessed.
- Coalescing window: intra-burst gaps max out at 10 ms, and anything at or above 100 ms cannot split a burst of this shape.
  Candidates:
  - 100 ms (finest useful step granularity)
  - 250 ms (5x margin over the observed max plus scheduler headroom)
    Erratum (2026-11-28): 250 ms is a 25x margin over the observed 10 ms maximum, not 5x.
    The measured data and the candidate values are unchanged.
  - 500 ms (the current placeholder, most conservative)

  The pending real-agent trace is the named confirming input for whichever value is chosen.
