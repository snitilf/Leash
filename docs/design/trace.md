# Trace and session report

- Status: settled (slate 2 closed 2026-07-08)
- Governs: the per-run directory layout, the JSONL event schema, durability, and the human-readable session report.
- Cites: FR-2, FR-3, FR-5, FR-16, FR-19, FR-21, NFR-3, ADR-0002, ADR-0010, ADR-0011, ADR-0019.
  [`architecture.md`](architecture.md) defines invariants I2, I3, and I4.

The trace is the ground-truth account of what the agent did, and the supervisor alone authors it (FR-3, I2).
This file fixes where the trace lives, the shape of each event, and the session report that Leash derives from the trace at run end.
The notify loop produces events in decision order ([`notify-loop.md`](notify-loop.md), ADR-0011).
[`../CONTEXT.md`](../CONTEXT.md) defines the terms.

## 1. Per-run directory

Each run owns one directory under an operator-configurable state directory, which defaults per XDG (FR-21):

```
$XDG_STATE_HOME/leash/runs/<run-id>/
  meta.json         run-start facts: mode, attendance, policy digest, kernel + Landlock ABI +
                    Landlock residuals, snapshot mechanism stamps, argv, workspace path, start time
  trace.jsonl       the ordered, append-only event stream
  report.txt        the human-readable session report, written at run end
  snapshots/        per-step snapshot state (see snapshot.md)
  rewind/           safety snapshots taken by `leash rewind`, `undo-<n>/`, outside the chain
```

The state directory lies outside the workspace, and in enforce mode the child is denied access to it (FR-21, FR-3).
An implicit, first-ranked seccomp deny (`implicit:state_root`, ADR-0024) refuses every access to the state root, reads included.
It also refuses moving, replacing, or altering the ancestors of the root, before any policy rule.
Landlock backs it up only where no policy grant overlaps the root, and where none overlaps, it denies reads as well as writes.
A snapshot run refuses before spawn when a write-class grant overlaps the state root (ADR-0024).
An escape test confirms that the child cannot open `trace.jsonl` under any path, including `/proc` self-reference ([`escapes.md`](escapes.md), I2).

The `<run-id>` is a UTC timestamp plus a short random suffix, such as `20260708T153012Z-7k3m9q`.
It is a compact ISO-style timestamp, a hyphen, and six characters of lowercase base32 (section 5).
It sorts by start time in a directory listing, is unique without coordination, and is a single safe path component.

## 2. Event schema

`trace.jsonl` is one JSON object per line, appended in decision order and never rewritten (FR-2, FR-16).
FR-16 mandates a documented machine-readable format and gives JSONL as its example.
The field set aligns with the draft agent-audit-trail schema where practical (FR-16), and it carries a `schema_version` so a reader can decode it without guessing.

Every event shares an envelope and adds a type-specific body under `type`:

| Field | Meaning |
|---|---|
| `seq` | monotonic sequence number, the authoritative order (decision order, ADR-0011) |
| `ts` | supervisor wall-clock timestamp at the moment of decision |
| `type` | `run_start`, `syscall`, `step`, `cgroup_kill`, `capture_failed`, or `run_end` |

A `syscall` event, the common case, adds:

| Field | Meaning |
|---|---|
| `pid` | the child pid that trapped |
| `syscall` | the syscall name |
| `fact` | the typed fact the decision was made on: filesystem path plus access mode, network host plus port, process-creation flags, cross-process target pid, or binary |
| `decision` | `allow`, `deny`, or `ask` |
| `ask_resolution` | present only for an `ask`: `approved`, `denied`, `timed_out`, or `unattended` |
| `matched_rule` | the id of the policy rule that decided it, or the base rule ([`policy.md`](policy.md)) |
| `would_deny` | present in record-only when a present policy would have denied (ADR-0010) |
| `errno` | present only on an enforce-mode realization failure (`failsafe:realization`) or an invalid metadata operand (`failsafe:unsupported_operand`): the symbolic errno name the child received, e.g. `ENOENT` or `E2BIG` |
| `operand_decisions` | present for enforce-mode two-path filesystem operations. One independent `path`/`dest` decision and matched-rule id per required access mode |

Fact details fixed by the notify loop:

- A two-path filesystem fact (`rename`, `link`, `symlink` families) carries the second path in an optional `dest` field alongside `path`.
  Single-path facts omit it.
  In enforce mode, `operand_decisions` records the independent evidence for each operand that is actually authorized.
  For symlink creation, only `dest` appears, because `path` is stored link text, not a resource that Leash accesses.
- An event whose decision was made without a trusted typed fact carries the `raw` fact family with no fields.
  These are the denied-and-recorded set ([`syscalls.md`](syscalls.md) section 5), and a case-C event where Leash cannot read the pointer argument within its cap ([`notify-loop.md`](notify-loop.md) section 4).
  A case-C event is a deny, except for the record-only network allow fixed below (ADR-0019, recorded 2026-07-23).
  The envelope's `syscall` field still names the call, which is the recordable substance of those events.
- A process-creation fact carries optional `flags`.
  `clone` and `clone3` fill it from the kernel-trusted scalar or bounded `clone_args` read, and `fork` and `vfork` omit it.
- A cross-process fact always carries `target_pid`, read from the kernel-trusted scalar register argument (`ptrace`, `process_vm_readv`, `process_vm_writev`).
  `pidfd_getfd` produces no cross-process fact at all.
  Its pidfd argument cannot be safely resolved under `CONTINUE`, so it carries the `raw` family instead.
  Leash denies and records it in both modes as a member of the denied-and-recorded set ([`syscalls.md`](syscalls.md) section 5), under the `sr4:pidfd_getfd` id, because an imported fd is I/O that the trace cannot otherwise attribute (ADR-0019, recorded 2026-07-23).
- A network fact carries the destination `host` string and `port` parsed from the trapped `sockaddr`.
  By the recorded decision of 2026-07-23 (the issue #26 hygiene pass), `host` carries the canonical form of the destination.
  Leash writes an IPv4-mapped IPv6 address as its IPv4 form, so a dual-stack `connect` to `93.184.216.34` records `"93.184.216.34"` and never `"::ffff:93.184.216.34"` ([`policy.md`](policy.md) section 2.2).
  A native IPv6 destination is unchanged.
  This narrows the set of values the field can take without changing its type, so `schema_version` does not move, and a reader that accepted the mapped form still decodes the canonical one.
  Older traces can carry the mapped form, so a reader that spans both forms should canonicalize on its own side.
  If Leash cannot read or parse the `sockaddr` within its bound, it records the event as `raw`.
  In record-only mode that raw network event is allowed, because record-only enforces nothing outside the denied-and-recorded set (ADR-0019, recorded 2026-07-23, and FR-9 and I3 carry the same mode scope).
  In enforce mode, the same untrusted network fact denies fail-closed.
- A realization failure is an enforce-mode filesystem event under `failsafe:realization`, for an operation that the confined broker cannot carry out ([`syscalls.md`](syscalls.md) sections 3.1 and 4).
  It arises in two places.
  When path preparation fails before policy evaluation, it is the only event for the syscall.
  When an allowed operation cannot be realized after Leash records the allow, it is a second event for the same syscall and fact, written after the `allow` and before Leash answers the agent.
  That happens when the kernel refuses to inject the descriptor, or the broker refuses an `O_PATH` open of a kind it cannot reopen.
  It stays a fail-closed `deny`, and the child receives the errno that the event names.
  The event records that errno by symbolic name in `errno` (an unnamed value is written `errno_<n>`).
  This is an additive optional field, so `schema_version` does not move, and a reader that ignores it still decodes the event.
  The same decision covers different situations, and the errno lets a reader tell them apart without changing what the decision means:
  - A path that does not exist (`ENOENT`, `ENOTDIR`), which the kernel would have answered the same way for an unconfined process.
  - A refused resolution (`ELOOP` from a magic link, `EXDEV` from an escape beneath the authoritative root), which is a security refusal.
    The exception is `EXDEV` or `ELOOP` after a recorded allow on an `openat2`, where the caller's own `resolve` restriction refuses its spelling.
  - A realization that the allow cannot complete: `EMFILE`, `ENFILE`, `ENOMEM`, or `EIO` from a refused injection, `EOPNOTSUPP` from an `O_PATH` kind the broker does not reopen, and `EACCES` from an `O_PATH` substitute that the file mode refuses to reopen for reading.

In a run with no policy, `matched_rule` carries a fixed base id that names what decided the event:

- `base:record_only` (the record-only base allow, [`policy.md`](policy.md) section 3)
- `sr4:io_uring`, `sr4:pidfd_getfd`, and `sr3:foreign_abi` (the denied-and-recorded set)
- `failsafe:memory_read` (a case-C deny)
- `failsafe:realization` (an enforce-mode path preparation failure, or a realization failure recorded as a second event after the allow, either with its `errno`)

An enforce run with a policy adds two ids.
Both rank before every policy rule (FR-21, ADR-0024).

- `implicit:state_root`, the implicit deny of the state root and of moving, replacing, or altering its ancestors
- `implicit:supervisor_proc`, the implicit deny of the supervisor's and broker's `/proc/<pid>/` trees

A snapshot run (`snapshot_integrity`) adds these:

- `implicit:cgroup`, the implicit deny of every cgroup2 mount, found by path or by the filesystem type of the pinned handle, and of moving, replacing, or altering its ancestors, ranked the same way (ADR-0024 decision 4)
- `snapshot:aio`, `snapshot:clone3`, and `snapshot:xattrat` (a call answered `ENOSYS`, ADR-0024 and ADR-0025)
- `snapshot:metadata`, which only a seccomp filter and run flag that disagree can produce

`failsafe:unsupported_operand` is a metadata call whose own arguments the kernel would refuse (ADR-0025).
It carries the `errno` that the child received, such as `E2BIG` or `EINVAL`.
The `landlock_residuals` field also carries `landlock:snapshot_store_read_overlap` when a read-only grant overlaps the state root or a cgroup2 mount (ADR-0024 decision 5).
These ids are trace vocabulary, not policy rules.
A loaded policy's rule ids never collide with them, because they carry a `:` and rule ids are plain names.

`run_start` carries the same facts as `meta.json`, so the stream is self-contained.
`step` marks a committed step boundary with the step index (FR-17, [`snapshot.md`](snapshot.md)).
`run_end` carries the exit status of the child tree and the final committed step index.

A snapshot run (`snapshot_integrity`, ADR-0024) adds one optional field to `run_start` and `meta.json`, optional fields to `step` and `run_end`, and two event types.
All are additive, so `schema_version` does not move, and a reader that ignores them still decodes the trace.
Non-snapshot runs write none of them.

- `run_cgroup` is the absolute path of the run cgroup, `leash-<run-id>` under Leash's own cgroup.
  Rewind reads it to check that the cgroup is gone (ADR-0024 decision 17).
- A `cgroup_kill` event is written when Leash kills a run cgroup or hits a per-entry error during stale cleanup.
  `reason` is one of these:
  - `run_end`: the root exited and Leash killed leftover processes.
  - `abort`: the run failed closed and Leash killed the whole tree.
  - `stale_cleanup`: Leash found the cgroup of a dead run at the start of this run and removed it, or inspecting its lock or cgroup failed.

  A stale-cleanup error on the run lock or cgroup emits a `stale_cleanup` event with `error` set and no kill performed.
  The trace does not record kills that the `RunCgroup` `Drop` backstop performs on unwind or early return.
  `cgroup` is the target cgroup's name.
  `processes` is the count listed in `cgroup.procs` just before the kill, and it is absent when Leash cannot read the list or attempts no kill.
  `error` is present only in these cases:
  - checking the lock, or opening or killing the cgroup, failed
  - `populated` did not reach 0 in time
  - in an `abort` event with `processes` 0 and no `run_end`, taking or binding the run lock failed before any process entered the cgroup

  `removal_error` is present only when the kill succeeded and removing the cgroup directory or its descendants failed.
  At run end, Leash records that failure here without discarding `run_end`.
  At run end, the event precedes `run_end`.
  Leash writes an abort event on a best-effort basis, because the trace itself can be what failed.

ADR-0022 requires snapshot-enabled runs to record their backend and consistency-contract version, and to bind each successful step to its durably published snapshot.
These additions are required design, with schema implementation and validation pending.
Existing live-copy captures must not be relabeled exact.
A failed or unpublished capture must not produce a successful step.
A published snapshot without its committed step is an orphan during recovery.
Leash must represent a failed final capture as failure, not as a successful final boundary.

A snapshot run also writes these (ADR-0024 decisions 10, 14, and 16), all additive and all absent from a run that takes no snapshots.

- A `step` event of a snapshot run carries, besides `step`:
  - `manifest_digest`: the lowercase hex sha256 of the exact manifest bytes the store published for the step, as `load_manifest` returns it.
  - `capture_pause_us`: microseconds the agent tree was frozen, from the start of the freeze to just before Leash writes the step event.
    The event must be durable before the thaw, so the thaw wait is not included.
    It is `0` for step 0 and the final step, where no agent is running.
  - `capture`: `{"entries": <files, directories and symlinks captured>, "bytes": <sum of regular-file sizes>, "new_objects": <content objects this capture added to the store>}`.

  Leash writes a `step` event, and syncs the trace, only after it confirms that the cgroup is still frozen and the manifest is published, and before the thaw.
  The frozen re-check runs after the capture and before the manifest is published, so a manifest exists only for a capture made under an unbroken freeze.
  Step 0 is captured after the run cgroup exists and before the agent is created, so its event follows `run_start` and any `stale_cleanup` events.
  The final step is captured after `cgroup.kill` reported `populated 0`.
  Its event follows the `cgroup_kill` event with reason `run_end` and precedes `run_end`.
  Leash also prints each digest to stderr as `leash: step <n> snapshot <digest>` when its step commits.
- `run_end` carries `chain_head`: the chain head over every committed step digest, `restore::chain_head` over the `(step, digest)` pairs the store returned.
  Leash recomputes it from those digests and never reads it back from the trace, and it prints it at run end as `leash: snapshot chain head <head>`.
  It is absent in a run that takes no snapshots and in a run that aborted, which has no `run_end`.
  `final_step` names the last committed step.
- A `capture_failed` event is written, on a best-effort basis because the trace can be what failed, when a capture boundary fails and the run aborts closed.
  It carries `step` (the step the boundary would have closed), `phase`, and `error` (text).
  `phase` is one of these:
  - `freeze`: `frozen=1` was not confirmed in time.
  - `capture`: the store failed to capture or publish, or a limit was hit.
  - `frozen_check`: the cgroup was no longer frozen after the capture, checked before the manifest is published.
  - `step_event`: the step event failed to write or to become durable.
  - `thaw`: `frozen=0` was not confirmed in time.
  - `chain_head`: the final step was committed, and the chain head over the committed digests failed to compute.

  A failed boundary has no committed step, except `thaw` and `chain_head`.
  After a `thaw` failure the step event was already durable, so the step is committed, and a `chain_head` failure follows a committed final step.
  A `step_event` failure can leave an event in the file that was never made durable.
  After a failed trace write, which can leave a torn line, Leash writes no `capture_failed`, because it would be glued onto the torn line and make the trace unparseable.
  After a failed sync, the event is whole in the file, so Leash writes `capture_failed`.
  `capture_failed` with phase `step_event` for step N, after the event for step N, un-commits step N.
  The only orphan is a `step_event` failure: the manifest was published, and no durable step event names it.
  A `frozen_check` failure leaves no manifest, because the check runs before the manifest is published, and a `thaw` failure leaves a committed step.
  The run then kills the whole run cgroup (a `cgroup_kill` event with reason `abort`), exits 125, and writes no `run_end`.
  After a `chain_head` failure, the end-of-run kill (reason `run_end`) has already been recorded, so no `abort` kill follows.
  Hitting a capture limit (entries, total bytes, per-file size, store growth) is a `capture` failure, so it ends the run.
- A snapshot run records the `clone3` `ENOSYS` denial and the legacy AIO denial as events (matched rules `snapshot:clone3` and `snapshot:aio`).

The committed steps of a run come from its trace, not from the manifests on disk (ADR-0024 decision 16).
A step is committed when its `step` event is in `trace.jsonl` and is not followed by `capture_failed` with phase `step_event` for the same step.
A manifest with no such event is an orphan: published, never committed.
`leash diff` takes its default step from the committed steps.
`restore::recompute_chain` takes the committed step list and hashes only those manifests.
Digests still come from the manifests, never from the trace.
The reader is `store::read_trace` (`store::committed_steps_from_trace` is its committed list), and `store::published_steps` lists the manifests on disk, orphans included.

The trace is read as untrusted input:

- The file is opened without following a symlink and must be a regular file.
- It has no size cap, because the trace grows with agent activity and a cap would make an honest run un-diffable.
- The read stops at the size the file had when it was opened, so a file that keeps growing cannot extend it.
- Each line is at most 1 MiB (`TRACE_LINE_CAP`), and Leash refuses an empty line because the recorder never writes one.
- There are at most 1,000,000 step events (`TRACE_STEP_CAP`).
- Step events must ascend, and a malformed event that can decide commitment is an error.
- Readers also check three more things.
  The first event is a `run_start` (rewind requires it, and requires it to agree with `meta.json`).
  There is only one `run_start`.
  Every step digest is 64 lowercase hex digits.
- The shared reader refuses a second `run_start` and a malformed digest itself, and it reports whether the first event was a `run_start` for the caller to require.
- A final line with no newline is a write torn by a crash, and the reader ignores it.

The `fact` is what the supervisor resolved, not what the child's memory said after the fact.
The trace records the kernel-trusted value that the decision used (I4), so the trace and the decision cannot disagree.
What "resolved" means depends on the mode.
In enforce mode, it is the `openat2` anchor-based resolution of [`syscalls.md`](syscalls.md) section 4.
In record-only mode, Leash realizes allows with `CONTINUE` (ADR-0017).
The supervisor then records the once-read path made absolute by prefixing the kernel-trusted `/proc/<pid>/cwd` (for `AT_FDCWD`-relative paths) or `/proc/<pid>/fd/<dirfd>` (for dirfd-relative paths).
It does not chase symlinks within the path and does not collapse `..` components, so the recorded value is the argument as the child presented it, anchored.
If the supervisor cannot read that `/proc` anchor, it records the path relative, as the child gave it, and the syscall is still allowed.
The anchor is a supervisor-side convenience for the trace, not child memory, and record-only enforces nothing (ADR-0010), so a failure to anchor never denies.
This is distinct from a failure to read the path pointer itself.
That pointer is untrusted child memory, and its failure denies as a case-C event ([`notify-loop.md`](notify-loop.md) section 4).

## 3. Ordering and integrity

Order is the `seq` field, and it is decision order because the loop is single-threaded (ADR-0011).
There is no reordering, no interleaving, and no synchronization to reason about (ADR-0002).
The child contributes to the trace only by attempting syscalls, and it has no channel to read, delay, or suppress an entry (I2, FR-3).
The recorder is the single writer.

The record-before-respond order ([`notify-loop.md`](notify-loop.md) section 3) means that Leash writes an event before it releases the action the event describes.
The trace can never lag reality in the unsafe direction, because no allowed action is absent from the trace.
A recorder write failure denies the action and aborts the run (I3), because an unrecordable action must not proceed.

## 4. Durability

The trace is evidence, so it must survive the failure modes it documents.
The tension is NFR-2: an `fsync` per event would put a disk flush on the decision path of every mediated syscall.

The design fsyncs at step boundaries and at run end, not per event.
Within a step, events live in the append buffer and the OS page cache.
This protects the trace against a supervisor crash at full speed, because the page cache outlives the process and the OS flushes it.
It bounds what a power loss can lose to the events of the final, not-yet-quiesced step.
That is acceptable, because the same power loss also stopped the child, so no unflushed event describes an action that the machine outlived.
A stricter per-event fsync is an opt-in flag for runs that value durability over overhead (section 5).
This durability claim is one to test, not assume (NFR-5).
The fault test kills the supervisor mid-step and confirms that the flushed prefix of the trace is intact and consistent.

## 5. Parameters fixed at slate 2

- `<run-id>` format: UTC timestamp plus six random base32 characters, e.g. `20260708T153012Z-7k3m9q` (section 1).
  Leash chose it over a ULID because the timestamp is readable in a plain `ls`.
- fsync granularity: step-boundary by default, per-event as an opt-in flag (section 4).
- Envelope field names are fixed as documented in section 2 (`seq`, `ts`, `type`, `pid`, `syscall`, `fact`, `decision`, `matched_rule`, `would_deny`).
  Mapping to the agent-audit-trail draft is a deferred alignment pass (FR-16 is a SHOULD-align, not a MUST-match).
  The trigger is the M1 serializer: when it is written, the review of the draft's then-current shape happens, and any renames land as a `schema_version` bump.

## 6. Session report

At run end, the supervisor writes `report.txt`, the human-readable summary that FR-5 requires.
Leash derives it entirely from the trace and never from a second source that can disagree.
It lists the files touched, executed binaries, process-creation attempts, cross-process control attempts, and network connections attempted, each with its decision, grouped for a human to skim.
It also lists the denied attempts that carry no typed fact, including the denied-and-recorded set and the case-C denies of section 2, so a refused action is visible even without a fact to name it.
It names the active mode (FR-19).
A record-only report says so in as many words and never uses enforcement language for a run that enforced nothing (ADR-0010).
The report is regenerable from `trace.jsonl` alone, so a run can be re-summarized without re-running the agent.

The report renders a realization failure ([`errno`](#2-event-schema) present) by its errno, not by its `deny` decision alone.
`ENOENT` and `ENOTDIR` mean that the path, or a component of it, does not exist.
The report shows such a path as `not found`, because the policy refused nothing and a reader must not take a glibc locale probe for a blocked access.
Any other errno is a refusal or a failed realization and renders as `denied (<ERRNO>)`, for example `denied (ELOOP)`, so the cause stays visible.
An event with no `errno` (every policy decision, and traces written before the field existed) renders as `denied` exactly as before.
The decision recorded in the trace is unchanged in all cases, and only the report's wording differs.
