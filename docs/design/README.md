# Design

This layer says how Leash is built.
It was written after the specification was settled.
Every design choice cites the spec requirement it satisfies.
A hard-to-reverse trade-off also cites an ADR.

Status: frozen on 2026-07-08.
The M0 spike gate passed on that date, narrowed to the x86-64 leg by ADR-0014 (the ARM64 target is deferred, spec OQ-9).
A recorded decision amends a frozen file.
Each amendment carries its provenance where it lands, as an inline date or an ADR citation.
The 250 ms window's provenance is its parameters row below.
`cli.md` was added after the freeze by the decisions of 2026-07-11 (FR-22).

## Reading order

1. [`architecture.md`](architecture.md) covers the system and trust model, invariants I1-I5, module decomposition, and the supervisor lifecycle.
   Read it first, because every other file cites its invariants.
2. [`syscalls.md`](syscalls.md) lists which syscalls are mediated, denied and recorded, or passed through, and how each allow is realized safely (FR-4).
3. [`notify-loop.md`](notify-loop.md) describes the notify-fd protocol and the fail-closed enumeration (FR-9).
4. [`policy.md`](policy.md) defines the TOML schema, evaluation, and Landlock derivation (FR-18).
5. [`trace.md`](trace.md) defines the run directory, the event schema, and the session report (FR-2, FR-16, FR-5).
6. [`snapshot.md`](snapshot.md) covers step detection, the capture barrier, rewind, and diff (FR-11-13, FR-17).
7. [`escapes.md`](escapes.md) traces each escape vector to its mechanism (SR-2, NFR-5).
8. [`cli.md`](cli.md) covers the command surface, run lifecycle announcements, and exit codes (FR-5, FR-19, FR-20, FR-21, FR-22).

## Parameters

Every design parameter is fixed.
Most were fixed at the closing slate of 2026-07-08.
The coalescing window closed last, on 2026-07-13, from the M1 overhead measurements ([`../measurements/0001-m1-overhead.md`](../measurements/0001-m1-overhead.md), with OQ-5).

| Parameter | Where | Resolution | Closed |
|---|---|---|---|
| Path/binary glob syntax and anchoring | `policy.md` section 2.1 | gitignore-style `*` / `**` / `?`, anchored to the full resolved path | slate 2 |
| Host matching | `policy.md` section 2.2 | exact hostname, `*.suffix`, IP, CIDR. Hostname rules resolve in the supervisor against the connected IP, and the residual is named in `escapes.md`. IPv4-mapped IPv6 forms normalize to IPv4 on both the destination and the rule side. | slate 2, amended 2026-07-23 for #26 |
| `mode = ["execute"]` vs the `exec` table | `policy.md` section 2.3 | one control, the `exec` table, with no `execute` mode on `fs` | slate 2 |
| Run-id format | `trace.md` sections 1, 5 | UTC timestamp + 6-char base32 suffix, e.g. `20260708T153012Z-7k3m9q` | slate 2 |
| fsync granularity | `trace.md` sections 4, 5 | step-boundary default, per-event as an opt-in flag | slate 2 |
| Event envelope field names | `trace.md` sections 2, 5 | fixed as documented. Audit-trail draft alignment is deferred to the M1 serializer, and renames land as a `schema_version` bump | slate 2 |
| `openat2` resolve-flag set, in-workspace symlinks | `syscalls.md` section 4 | `RESOLVE_BENEATH \| RESOLVE_NO_MAGICLINKS` beneath the workspace (in-tree symlinks work), `RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS` for other roots, `RESOLVE_IN_ROOT \| RESOLVE_NO_MAGICLINKS` for the `/` anchor (ADR-0023) | slate 2 |
| Socket fidelity for a host-enforced network operation | `syscalls.md` section 3.5 | the supervisor duplicates the child's actual socket with `pidfd_getfd`, and the confined broker operates on the shared open file description | ADR-0020 |
| Child memory-read cap | `notify-loop.md` section 2 | 4096 bytes (path), 128 bytes (`sockaddr`), kernel struct size (`clone_args`), 65,535 bytes for a destination-bearing `sendto` payload and as the absolute fixed-read ceiling. Over cap denies, except a malformed or over-cap network address in record-only, which records a `raw` allow (`notify-loop.md` section 2, case C) | ADR-0020, amended 2026-07-23 |
| Ask timeout default | `notify-loop.md` section 5 | 60 seconds, operator-configurable, and a timeout denies (FR-10) | slate 2 |
| Coalescing window for step detection (FR-17) | `snapshot.md` section 1 | 250 ms, set from the M1 gap measurements (`measurements/0001` section 4.3: intra-burst gaps max 10 ms, 25x margin). The first real agent-session trace is the confirming input | 2026-07-13, with OQ-5 |
| Upperdir size limit | `snapshot.md` section 6 | 2 GiB default, operator-configurable. Preflight warns when free disk is below the cap, and hitting it fails closed | slate 3 |

## Governing decisions

The design builds on these ADRs:

- ADR-0002: supervisor and child are separate processes.
- ADR-0003 as refined by ADR-0013: defense in depth, with a kernel backstop per expressible dimension.
- ADR-0004: declarative policy.
- ADR-0006: mediate at the OS boundary.
- ADR-0009 as refined by ADR-0014: snapshot mechanism, M0 gate met on x86-64.
- ADR-0010: two modes.
- ADR-0011: single-threaded notify loop.
- ADR-0012: kernel floor 5.19.
- ADR-0014: ARM64 target deferred.
