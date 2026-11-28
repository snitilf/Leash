# Command surface and run lifecycle

- Status: settled (decisions taken 2026-07-11)
- Governs: the operator-facing command surface, run lifecycle announcements, and exit codes.
- Cites: FR-5, FR-11, FR-12, FR-13, FR-19, FR-20, FR-21, FR-22, ADR-0010, ADR-0024.
  Module boundary from [`architecture.md`](architecture.md) section 4.

The `cli` parses arguments, computes attendance, resolves the state root, selects and stamps the mode, dispatches, and maps the outcome to an exit code.
It never touches the notify fd and never decides a syscall.
Every decision belongs to the `supervisor` and the `policy` engine ([`architecture.md`](architecture.md) section 4).
This file fixes the command grammar, how a run is announced and torn down, and what the shell sees when it finishes.
[`../CONTEXT.md`](../CONTEXT.md) defines the terms.

## 1. Command surface

The `run` command starts a supervised run:

```
leash run [--unattended] [--state-dir <dir>] [--policy <path> [--snapshots]] [--ask-timeout <seconds>] -- <command...>
```

The `--` separator is required.
Everything after it is the child command, and it passes to the child verbatim.
That includes arguments that look like flags.
`leash run -- rm -rf ./build` runs `rm` with `-rf ./build`, and Leash never parses the `-rf`.

`--state-dir`, `--policy`, and `--ask-timeout` accept both the space form and the equals form: `--state-dir <dir>` and `--state-dir=<dir>`, `--policy <path>` and `--policy=<path>`, `--ask-timeout <n>` and `--ask-timeout=<n>`.
`--unattended` takes no value.
`--snapshots` takes no value and is described in the `run --snapshots` section below.
`--ask-timeout <seconds>` sets the FR-10 attended-ask timeout, in whole seconds from 1 to 3600 (`1..=3600`), with a default of 60.

Two top-level options exist, and only as the first argument, before any subcommand.
`-h` or `--help` prints the usage text to stdout and exits 0.
`-V` or `--version` prints `leash <version>` (the crate version) to stdout and exits 0.
Both run before any platform check, so they work on hosts that cannot supervise.
They take nothing after them, so `leash --help extra` is a usage error.
They are not subcommand flags.
`leash run --help` is not supported and keeps the `run` grammar above.
It is a missing-`--` error, or an unknown-flag error if a `--` follows.
Leash never parses anything after `--`.

Every usage error exits 2 (section 6) and prints a message to stderr that names the mistake.
The normative set:

| Usage error | Condition |
|---|---|
| no subcommand | `leash` invoked with no arguments, or a bare option before any subcommand other than `--help`/`-h` and `--version`/`-V` |
| top-level option with extra arguments | `--help`, `-h`, `--version`, or `-V` followed by any further argument |
| unknown subcommand or flag | a subcommand that is not `run`, `runs`, `diff` or `rewind`, or a flag the subcommand does not accept |
| `run` without `--` | `run` invoked with no `--` separator |
| empty command after `--` | `--` present but nothing follows it |
| a flag given twice | `--unattended`, `--state-dir`, `--policy`, `--snapshots`, or `--ask-timeout` repeated |
| `--snapshots` without `--policy` | `--snapshots` given and no `--policy` (snapshots are enforce mode only, FR-22) |
| `--state-dir` missing its value | `--state-dir` is the last token before `--`, or is immediately followed by `--` |
| `--policy` missing its value | `--policy` is the last token before `--`, is immediately followed by `--`, or is given as `--policy=` |
| `--ask-timeout` missing its value | `--ask-timeout` is immediately followed by `--`, or is given as `--ask-timeout=` |
| `--ask-timeout` invalid | the value is not a whole number of seconds in 1..=3600 |

Run management uses explicit operator actions:

```
leash runs [--state-dir <dir>]
leash runs prune <run-id>... [--state-dir <dir>]
```

`runs` lists each run directory with its id, mode, start time in Unix epoch milliseconds, command, and exit outcome.
It reports corrupt or incomplete runs instead of skipping them.
A missing runs directory produces an empty listing.
The listing treats a run directory as untrusted input.
It never follows a symlinked run directory or file, reads only regular files, and never blocks on a fifo.
It lists a run as corrupt when its `meta.json` is over 64 KiB or its `trace.jsonl` is over 256 MiB.
A run id that is not printable ASCII is printed escaped.

`runs prune` requires at least one run id.
It is currently unavailable: it exits with an error and deletes nothing, until deletion can bind safely to the selected directories under concurrent changes.
No retention operation runs automatically.
The state directory accepts the same space and equals forms as `run`.
Unknown flags, missing values, duplicate flags, and unexpected positional arguments are usage errors.

### `diff` (FR-13)

```
leash diff <run-id>[:<step>] <run-id>[:<step>] [--state-dir <dir>]
```

`diff` compares the filesystem effects of two runs or two steps, old side first.
A missing `:<step>` means the highest committed step of that run.
Leash takes that step from the trace, never from a manifest that has no step event.
The step is plain decimal digits.
The run id is a plain directory name (not empty, not `.` or `..`, no `/`).
Either violation is a usage error, as is a missing or extra run argument.

The store is `<state-root>/runs/<run-id>/snapshots`.
Every component below the state root opens with `O_NOFOLLOW`, so Leash refuses a symlinked `runs`, run directory, or `snapshots`.
An unknown run, a run with no snapshots or no committed step, and an unknown step exit 2 with a message that names the problem.
A store or manifest that cannot be read, or that fails validation, exits 125 with the reason.
`diff` reads only the two manifests, and it never reads the workspace or object contents.

Output is one change per line, sorted by path (a rename by its old path), with two spaces after the status letter:

| Line | Meaning |
|---|---|
| `A  <path>` | present only in the new state |
| `D  <path>` | present only in the old state |
| `M  <path>` | regular file content changed (sha256 or size), or symlink target changed |
| `R  <old> -> <new>` | a regular file removed and one added with the same sha256 and size |
| `T  <path> (<from> -> <to>)` | entry kind changed, where kinds are `file`, `dir`, `symlink` |
| `m  <path> (<fields>)` | metadata changed, with fields in the order `mode`, `uid`, `gid`, `mtime`, `xattrs`, `acl` |
| `L  <path>` | only the hard-link grouping of an unchanged file changed |

A summary line follows.
It lists the non-zero counts in the order added, removed, modified, renamed, type changed, metadata changed, link changed, for example `3 added, 1 removed, 2 modified, 1 renamed`.
No changes prints `no differences`.
The exit code is 0 either way.
A path that contains a control character prints in quoted, escaped form, as `leash runs` does for ids.

Rules the output follows:

- A directory is reported as itself and for each entry inside it, and nothing is collapsed.
- A rename pairs removed and added files one to one.
  Candidates that share a hash pair in sorted path order, and the leftovers stay `D` and `A`.
- Hard links are one object.
  Names of one inode that gain new content are each `M`, never a rename.
  `L` considers only names present on both sides, so adding or removing one name does not flag its siblings.
- A file with changed content does not report `mtime`.
  Its mode, uid, gid, and xattr changes still appear as `m`.
- Directory mtimes change whenever an entry is added or removed, so they appear as `m` lines.

### `rewind` (FR-12)

```
leash rewind <run-id> [--step N] [--expect <digest>] [--no-undo] [--workspace <dir>] [--state-dir <dir>]
leash rewind <run-id> --undo <n> [--expect <digest>] [--no-undo] [--workspace <dir>] [--state-dir <dir>]
```

`rewind` restores the workspace of a finished snapshot run to step `N`.
When `--step` is omitted, it restores step 0, the workspace as it was before the agent started.
It is non-interactive, because the operator invoked it.
It prints the change summary before the first write, and the safety snapshot is the way back.
The rules it enforces are ADR-0024 decisions 17 to 22, and [`snapshot.md`](snapshot.md) section 5 describes the mechanics.

Flags:

- `--step N` is a plain decimal number.
- `--expect <digest>` is 64 hexadecimal digits, upper or lower case, kept outside the store by the operator.
  It must equal the chain head recomputed from the store, or the manifest digest of the target step.
  With `--undo <n>`, it must equal the manifest digest of the safety snapshot, which rewind prints when it takes one.
  Without it, Leash checks the store only against the trace beside it.
  An attacker who can write both the store and the trace is then not detected, and rewind says so (see the output below).
- `--no-undo` skips the safety snapshot.
- `--workspace <dir>` names the workspace when the working directory is not the workspace.
  A relative path resolves against the working directory.
- `--state-dir <dir>` is as for `run`, and it must lie outside the workspace.
- `--undo <n>` restores safety snapshot `n` of the run instead of a step.
  It cannot be combined with `--step`, because a safety snapshot is outside the chain.
  The undo store has no trace and no chain, so `--expect` is its only check against forgery.

These are usage errors, all exit 2:

- no run id
- a run id that is not a plain directory name
- a flag given twice
- an unknown flag
- a missing flag value
- `--step` or `--undo` that is not a non-negative whole number
- `--expect` that is not 64 hexadecimal digits
- `--undo` with `--step`
- an extra positional argument

Rewind runs these checks in order, each before any write to the workspace:

0. The process is not root.
   Leash refuses root first, before it opens the run directory, so no cleanup runs as root and no root-owned entry appears under the state root.
1. The run is a directory under `<state-root>/runs`, opened component by component with `O_NOFOLLOW`, and `meta.json` is a regular file of at most 64 KiB.
   Leash refuses an unknown run, a run with no `snapshots` directory, and a run whose metadata records no run cgroup (not a snapshot run).
2. The workspace (the working directory or `--workspace`, canonicalized) equals the workspace in `meta.json`.
3. The target step has a committed `step` event in `trace.jsonl` and a manifest in the store.
   Leash derives the committed steps from the `step` events of the trace (`store::committed_steps_from_trace`), never from the manifests on disk.
   A `step` event followed by `capture_failed` with phase `step_event` for the same step is not committed.
   The trace is untrusted input.
   One streaming reader reads it once through a handle, and `diff` uses the same reader, so the two agree on the committed steps.
   The trace has no whole-file size limit.
   The reader reads at most the size at open.
   Each line is at most 1 MiB, there are at most 1,000,000 step events, and only one line is held in memory at a time.
   An empty line refuses, because the recorder never writes one.
   The reader ignores a final line without a newline (a crash mid-write).
   Any other malformed line refuses.
   The first event must be a `run_start` that agrees with `meta.json`.
   A manifest with no committed `step` event is an orphan of an aborted capture and is not a target.
4. Leash recomputes the chain from the manifests of the committed steps, and an orphan manifest is not in it.
   The recomputed digest of the target must equal the digest in the trace's step event.
   When given, `--expect` must equal the chain head or that digest.
   These checks only read, and they come before Leash touches the run.
   The stale cleanup in check 5 is driven by the untrusted `meta.json`, so it runs only for a run whose trace and store passed.
5. The run is over.
   Leash takes `run.lock` without blocking, and a held lock means the run is live.
   The recorded run cgroup must be `Gone`.
   Leash refuses `Present` and `Unknown`, and the message names the cgroup.
   The stale cleanup (ADR-0024 decision 17) first handles a present cgroup of a dead run.
   It runs on the parent cgroup that `meta.json` records for the run cgroup.
   It does not skip any cgroup, so it can kill and remove every stale Leash cgroup under that parent, not only this run's.
   It touches a cgroup only when three things hold:
   - the name is a valid Leash run name
   - its run lock under this state root can be taken
   - its lock xattr matches that lock file's inode

   A missing `run_end` is fine, so a crashed run can be rewound.
6. Leash takes the workspace lock without blocking and holds it to the end.
   The lock is the `flock` on the workspace directory and the one under the state root (ADR-0026).
   A held lock refuses, whatever state directory the holder used.
   Leash scans, captures, and restores through the locked directory handle.
   The canonical path read back from that handle must equal the workspace that check 2 compared, or rewind refuses with `the workspace changed while rewind opened it`.
   A path component swapped for a symlink between the two cannot redirect the restore.
7. Leash verifies every store object that the plan writes, so a corrupt object refuses the rewind before the workspace changes.

Exit codes:

| Outcome | Exit code |
|---|---|
| rewound, or the workspace already matched | 0 |
| Usage error. Unknown run (a symlinked run directory counts as unknown). Run without snapshots, or not a snapshot run. Unknown step, or a step with no committed event. Workspace differs from the run's. State directory inside the workspace. Unknown `--undo` number (a symlinked undo directory counts as unknown). | 2 |
| Live run (lock held). Cgroup `Present` or `Unknown`. Workspace lock held. The workspace changed while it was opened. Trace, metadata, store or digest mismatch. A trace or metadata file that is not a regular file, a trace line over `TRACE_LINE_CAP`, or a `meta.json` over its cap. `--expect` mismatch. An undo store that is not exactly step 0 (an incomplete or forged safety snapshot). Safety snapshot impossible. Running as root. Apply failed. A failed write of the result to stdout. | 125 |

A failed write to stdout after the workspace was restored also exits 125, because the operator cannot be shown the result.
The workspace stays restored, and the error says that the output write failed.

Output goes to stdout, except warnings and errors, which go to stderr and start with `leash: `.
A successful rewind prints these lines, in order (angle brackets are values):

```
chain head: <64 hex>
step <N> digest: <64 hex>
safety snapshot: <state-root>/runs/<run-id>/rewind/undo-<n> (undo <n>)
safety snapshot digest: <64 hex>
to undo this rewind: leash rewind <run-id> --undo <n> --expect <64 hex> --workspace <dir> --state-dir <dir>
<change summary>
rewound the workspace to step <N>: <r> removed, <d> directories created, <w> files written, <l> hard links, <s> symlinks, <m> metadata fixes
rewind reverses filesystem effects only; anything the agent sent off this machine is not undone
```

- Leash prints the first two lines once the integrity checks pass.
  A refusal prints both values it compared in the error instead.
- The safety snapshot digest is the manifest digest of the snapshot.
  The undo command carries it as `--expect`, so Leash checks the undo against the value printed when it took the snapshot.
- The undo command is shell-quoted, so it can be pasted as printed.
- Without `--expect`, stderr says `leash: note: no --expect given; the store is checked only against the trace beside it, so a forged store and trace are not detected; pass the chain head printed at run end`, before the first write.
  With `--undo`, the note reads `the undo store is checked against nothing, so a forged undo store is not detected; pass the safety snapshot digest printed by the earlier rewind`.
- The change summary is the restore engine's.
  It is a counts line, then one `  <action> <path>` line per change, sorted by path.
  A path that holds a control character prints quoted and escaped.
- When the plan is empty, the output is `workspace already matches step <N>`, then the effects line.
  Leash writes nothing and keeps no safety snapshot.
- With `--undo <n>`, the first two lines are absent, the result line reads `restored the workspace from undo snapshot <n>: ...`, and Leash still takes a new safety snapshot first.
- With `--no-undo`, the safety snapshot and undo lines are absent.
  Stderr says `leash: warning: --no-undo: no safety snapshot is taken, so this rewind cannot be undone`.
  It then gives one warning per workspace entry that capture would refuse (`leash: warning: <path> cannot be captured (<reason>); the plan replaces or removes it`).
- The effects line is the last line of every successful rewind, an empty plan included.

The safety snapshot (ADR-0024 decision 21) is a complete store of its own at `<run-dir>/rewind/undo-<n>/`.
It lives outside `snapshots/`, so it is never part of the chain, never a step, and never reachable by `--step`.
The number is the lowest free one.
If Leash cannot take it, rewind exits 125 and names `--no-undo`.
This happens when capture refuses an entry (a socket, a mode-000 file) or a cap is hit.
Leash removes an unused safety snapshot again, after a refusal or when the plan is empty.
When the apply fails, the error names the safety snapshot and prints the `--undo` command that restores it.
On macOS, `rewind` exits 125 with a message that it requires linux.

### `run --snapshots` (ADR-0024)

```
leash run --snapshots [--unattended] [--state-dir <dir>] --policy <path> [--ask-timeout <seconds>] -- <command...>
```

`--snapshots` is available in enforce mode only, and it takes no value.
`--snapshots` without `--policy` is a usage error that exits 2 (FR-22), not a supervisor failure, so a record-only snapshot run cannot be requested.
The flag sets the run's `snapshot_integrity` stamp, which turns on everything ADR-0024 puts behind it:

- the run cgroup and run lock
- the workspace lock
- the implicit cgroup2 and state-root denies
- the capture barrier, with step 0 before the agent starts and a final step after it ends
- the chain head

`diff` and `rewind` read what such a run leaves, as their sections above describe.

The run refuses before spawn as a supervisor failure, with the message on stderr and no run directory created, in these cases:

- The host has no writable, delegated cgroup v2 with working `cgroup.freeze` and `cgroup.kill`.
  The message names the hint `systemd-run --user --scope -p Delegate=yes`, which is unverified until a CI leg runs it.
- The Landlock ABI is below 3.
  Tests cover this refusal through an injected probe, because no available host has an ABI below 3.
- A Landlock grant with write, truncate, make, remove, or refer rights overlaps the state root or any cgroup2 mount, as an ancestor or a descendant.
  Leash judges overlap on the anchors Landlock opens (a grant on a missing path is anchored at its deepest existing ancestor).
  The message names the rule, the grant path, the rights, and the protected path.

The refusals come in this order, all before any run directory or broker exists:

1. the Landlock ABI and the grant overlaps
2. the cgroup delegation probe
3. the workspace lock
4. the creation of the run cgroup

A failure to create the run cgroup, or any later failure before the run directory exists, is a supervisor failure.
It creates no run directory and removes the cgroup.
Taking or binding the run lock happens once the run directory exists.
A failure there leaves a run directory with `run_start`, a `cgroup_kill` event with reason `abort` that names the error, and no `run_end`.
It exits 125 with the empty cgroup removed.

While the run goes and when it ends, stderr carries the steps and how to undo the run:

```
leash: step 0 snapshot <64 hex>
leash: step <N> snapshot <64 hex>
leash: snapshot chain head <64 hex>
leash: run <run-id> recorded; report: <state-root>/runs/<run-id>/report.txt
leash: to undo this run: leash rewind <run-id> --expect <chain head> --workspace <dir> --state-dir <dir>
```

Leash prints each step line as it commits the step, so a run that crashed still showed its digests.
The chain head is the one that `rewind --expect` checks.
The last line is shell-quoted so it can be pasted, and it carries the workspace and state directory so it works from any directory.
Keep the chain head outside the state root.
Without it, `rewind` can check the store only against the trace beside it.

## 2. Mode selection

A run with no policy file is record-only (FR-19).
A run with `--policy <path>` is enforce mode.
Leash loads and validates the policy before the child exists and before it creates a run directory.
A load or validation error is a supervisor failure, not a mid-run decision.

Leash decides the mode once, before the child exists, and it MUST NOT change mid-run.
It announces the mode on stderr at run start, stamps it into `meta.json` and the `run_start` event, and names it in the session report (FR-19).
Record-only output MUST NOT be described as enforcement.
The announcement and the report say record-only in as many words, and they use no enforcement language for a run that enforced nothing (ADR-0010).

## 3. Attendance

A run is attended if and only if both stdin and stderr are terminals, tested with `isatty` on file descriptors 0 and 2.
`--unattended` forces unattended regardless of the terminal state (FR-20).
Leash stamps attendance into the trace and `meta.json`.
The notify-loop ask resolution treats an unattended ask as an immediate deny and records `ask_resolution: "unattended"`.
An attended ask prompts on the controlling terminal (`/dev/tty`) and lists every ask-matched action of the held syscall with its matched rule.
An approval realizes the allow.
A denial, an unreadable terminal, or the FR-10 timeout denies (`notify-loop.md` section 5).

## 4. State directory

The state root defaults per XDG through the recorder's resolution.
It is `$XDG_STATE_HOME/leash` when that variable is set, else `$HOME/.local/state/leash` (FR-21).
`--state-dir` overrides the default.
A relative `--state-dir` resolves against the current working directory.

The workspace is the canonicalized cwd at startup.
If Leash cannot canonicalize the cwd, the run refuses as a supervisor failure (section 6).
A run that cannot name its own workspace cannot isolate the state root from it.
Leash canonicalizes the effective state root through its deepest existing ancestor and appends the non-existing remainder lexically.
The root directory always exists, so this resolution is total.

The state directory MUST lie outside the workspace (FR-21), so the child cannot reach the trace through the workspace it is allowed to write.
If the resolved state root equals the workspace or lies beneath it, Leash refuses the run as a usage error before it creates anything.
Leash resolves both sides to canonical, existing-ancestor paths first.
That makes the check catch relative paths and symlinks that point into the workspace, not just literal prefixes.
A state root that does not yet exist but lies outside the workspace is accepted and created.

## 5. Run lifecycle and durability

A `run` proceeds in a fixed order.
stdout belongs to the child throughout, and every Leash announcement goes to stderr.

1. Preflight: probe the host and evaluate the result ([`architecture.md`](architecture.md) section 5.1).
   A refusal is a supervisor failure, with the message on stderr and no run directory created.
   In enforce mode, policy load and validation also happen here, before Leash creates any artifact or spawns the child.
   A snapshot run also creates its run cgroup here, after the delegation probe and the workspace lock ([`snapshot.md`](snapshot.md) section 2).
2. Create the run directory and write `meta.json`.
3. Announce the mode on stderr.
4. Append the `run_start` event and sync it, before the child is spawned.
5. Spawn the child ([`architecture.md`](architecture.md) section 5.2).
6. Serve the notify loop until the child tree exits ([`notify-loop.md`](notify-loop.md)).
7. Decode the wait status.
8. Append the `run_end` event and sync it.
9. Render `report.txt` from `trace.jsonl` and write it, create-new plus fsync.
10. Print the run id and the report path to stderr.

The `run_start` sync at step 4 precedes the spawn at step 5, so any run that produced a child also left durable evidence that it did.
The durability contracts follow from this order:

- A spawn failure leaves `meta.json` and a trace that contains the synced `run_start`, with no `run_end` and no report.
  It exits as a supervisor failure.
  The evidence that a run was attempted survives even though no child ran.
- A trace-write failure mid-run aborts fail-closed (the notify loop's case E, [`notify-loop.md`](notify-loop.md) section 4).
  Leash kills the child, appends no `run_end`, and writes no report.
  The partial trace is the evidence.
- An undecodable wait status is a supervisor failure.
  Leash stamps no `run_end`, because an untruthful exit stamp is worse than none.
  A reader must not receive an exit status that the supervisor cannot read.
- A report-write failure after a synced `run_end` is a supervisor failure.
  The trace is already durable, and `trace.jsonl` alone can regenerate the report ([`trace.md`](trace.md) section 6).
  The trace remains the authority, so the lost artifact is reconstructable and the run's account is not.

## 6. Exit codes

The exit code is normative (FR-22).
It follows the convention of wrappers like `timeout` and `docker`.
Leash passes the child's own result through, and it reserves a distinct code for a failure of the wrapper itself.

| Outcome | Exit code |
|---|---|
| child exited with status N | N |
| child killed by signal S | 128 plus S |
| usage error | 2 |
| supervisor failure | 125 |

`runs`, `diff`, and `rewind` have no child, so they exit only 0, 2, or 125 (the `diff` and `rewind` sections give their cases).

A supervisor failure is any of these:

- a preflight refusal
- a spawn or setup failure
- a run-loop abort (trace-write failure)
- an undecodable wait status
- a report-write failure

The code 125 is the one that `timeout` and `docker` reserve for a failure of the wrapper rather than the wrapped command.

One residual remains.
Leash passes the child's status through unchanged.
A child that itself exits 125 or 2 therefore looks the same at the shell as the corresponding Leash outcome.
The trace resolves it.
A present `run_end` carries the real child result, so the 125 or 2 came from the child.
An absent `run_end` means the supervisor failed before it stamped one.
The shell code alone cannot tell these apart, and the trace always can.

## 7. Module boundary

The orchestration of the run belongs to `supervisor::session`: preflight, the run directory, the lifecycle events, the spawn, the notify loop, and the report ([`architecture.md`](architecture.md) section 4).
The split keeps the security-critical machinery in the supervisor and leaves the cli a thin, testable argument-and-outcome layer.
