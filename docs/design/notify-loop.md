# The notify loop

- Status: settled (slate 2 closed 2026-07-08)
- Governs: the protocol the supervisor runs on the seccomp notification fd, how it reads child memory safely, and how every error path resolves to deny.
- Cites: FR-2, FR-3, FR-9, FR-10, FR-20, NFR-1, NFR-6, SR-2, SR-3, ADR-0002, ADR-0010, ADR-0011, ADR-0012, ADR-0019, ADR-0021.
  [`architecture.md`](architecture.md) defines invariants I2, I3, I4, and I5.

This is the state machine that turns one `seccomp_notif` into one decision and one event.
It runs on the single decision thread (ADR-0011).
[`syscalls.md`](syscalls.md) says which syscalls arrive here and how each allow is realized.
The two files share the allow-realization rule, in section 4 there and section 3 here, and they must agree.
[`../CONTEXT.md`](../CONTEXT.md) defines the terms.

### Enforce-mode realization (ADR-0020)

In enforce mode, a Landlock-confined broker process prepares and commits a pointer-bearing allow.
Preparation resolves and pins resources but performs no side effect.
The supervisor records the attempt and decision, checks `ID_VALID` again, and only then asks the broker to commit.
If that final validity check fails, the recorded attempt remains, but no side effect or response occurs.
Events describe observed attempts and decisions, not proof that an operation completed.
If the broker fails or exceeds its operation deadline, the supervisor aborts the run and closes the notification fd fail-closed.

## 1. The happy path

The loop handles one notification, start to finish, before it receives the next (ADR-0011):

1. Receive: `ioctl(SECCOMP_IOCTL_NOTIF_RECV)` returns a `seccomp_notif`.
   It holds the notification id, the child pid, the syscall number, and the register arguments (a kernel-trusted snapshot at trap time).
2. Validate: `ioctl(SECCOMP_IOCTL_NOTIF_ID_VALID)` confirms that the notification is still live (the child has not died, and the id has not been reused).
   If it fails, the child is gone and there is nothing to release (section 4, case B).
3. Gather facts: the supervisor uses register arguments directly.
   It reads any pointer argument (a path, a `sockaddr`) from `/proc/<pid>/mem` at the address the registers give, into a bounded buffer.
   It re-checks `ID_VALID` immediately after the read, so it discards a stale read (section 2).
   The result is a typed fact: syscall, resolved path or address, access mode, pid.
4. Evaluate: the typed fact goes to the pure `policy` engine (ADR-0004).
   The engine returns a decision (allow, deny, or ask) and the id of the matched rule.
   The engine reads no memory and performs no IO (NFR-6), because everything it needs is in the fact.
5. Record: the `recorder` writes the event (syscall, fact, decision, matched-rule id, mode, timestamp) before the supervisor sends the response.
   The order is load-bearing (section 3).
6. Respond: `ioctl(SECCOMP_IOCTL_NOTIF_SEND)` carries the response.
   The response is `CONTINUE`, an errno (a deny, or the spoofed return of a broker-executed operation), or an `ADDFD` injection whose return value is the injected fd number.
   The injection uses `SECCOMP_ADDFD_FLAG_SEND`, so the inject and the response are one atomic step.
   The allow-realization rule fixes which response applies.
7. Loop: receive the next notification.

An ask (FR-10) suspends step 4 until the operator answers or the timeout fires.
This is the only intentional block in the loop, and it is bounded (section 5).
Every other step is bounded by construction: the memory read is size-capped, the engine is total, and the recorder write is a bounded append.

## 2. Reading child memory safely

The child's pointer arguments are the whole TOCTOU problem (SR-2, I4).
The rules:

- Never dereference a child pointer in the supervisor's own address space.
  Read it out of `/proc/<pid>/mem` at the address from the trap-time registers.
- Bracket the read with `ID_VALID`: check validity, read, and check validity again.
  The supervisor discards a read that spans the child's death, and the id cannot have been silently reused underneath it.
- Cap every read.
  The caps are 4096 bytes for a path (`PATH_MAX`), 128 bytes for a `sockaddr` (`sizeof(struct sockaddr_storage)`), the current kernel struct size for `clone_args`, and 65,535 bytes for a destination-bearing `sendto` payload under ADR-0020.
  An enforce-mode `openat2` reads the base `open_how` plus bounded extension bytes under the rule in [`syscalls.md`](syscalls.md) section 4.
  The absolute ceiling for any fixed-size read is 65,535 bytes.
  An unbounded or attacker-chosen length is a denial of service on the single decision thread.
- A malformed or over-cap path or `clone_args` resolves to deny (section 4, case C), because the supervisor cannot build the trusted fact.
- A malformed or over-cap network address is the one arc in the section 4 enumeration that mode scopes, per ADR-0019 (recorded 2026-07-23 for #26).
  It matches the network-fact rule in [`trace.md`](trace.md) section 2.
  Record-only mode records a raw allow, and enforce mode records a raw fail-closed deny.
  This does not soften I3 or FR-9, which both carry that mode scope explicitly.
  Record-only mode enforces nothing outside the denied-and-recorded set (ADR-0010), so denying there would deny an action the mode never claimed to constrain.
- `pidfd_getfd` is the arc most easily confused with the previous one.
  It is denied and recorded in both modes, because an imported fd leaves the trace unable to attribute later I/O ([`syscalls.md`](syscalls.md) section 5, SR-4).
- The supervisor uses the value it reads once, to build the typed fact.
  For a pointer-argument allow, it never hands the value back to the child as a re-editable argument.
  That is why the allow-realization rule (section 3) forbids `CONTINUE` for pointer-argument decisions.
  `CONTINUE` re-reads child memory at kernel-execution time, which reopens the window this read just closed.

## 3. The allow-realization rule, and why record precedes respond

[`syscalls.md`](syscalls.md) section 4 owns the allow-realization rule.
In short:

- `CONTINUE` only for a decision on the syscall number or scalar registers.
- `ADDFD` with a broker-opened fd for a pointer-argument allow that returns an fd.
- Broker-executed with a spoofed return for a pointer-argument allow that returns no fd.
- `execve` alone is allowed by `CONTINUE`, under the Landlock `FS_EXECUTE` backstop.

The rule binds decisions that constrain.
In record-only mode, every allow is realized with `CONTINUE`, and the event carries the once-read value from step 3.
[`escapes.md`](escapes.md) section 4 names the residual (ADR-0017).

Record precedes respond (step 5 before step 6), because the trace is the authority (FR-3, I2).
The child must never take an action that the supervisor cannot record.
If the recorder write fails, the decision resolves to deny and the run aborts (section 4, case E), rather than release an unrecorded action.
This is the concrete meaning of "the supervisor is the sole author of the trace" on the write path: an unrecordable allow is not an allow.

## 4. Fail-closed enumeration

This table lists every failure path that the loop handles fail-closed, and how each prevents an unapproved action (FR-9, NFR-1, I3).
The enumeration is finite and checkable because the loop is single-threaded (ADR-0011).
[`escapes.md`](escapes.md) lists the escape or fault test that proves each arc (I5).
A deny is a decision and is written as an event (FR-2).
Only a notification dropped before any decision or realized effect records no event, because its syscall never took effect.
[ADR-0021](../adr/0021-accept-wait-killable-recv-post-send-race.md) accepts the post-`SEND` reply-loss race, and this fail-closed claim explicitly excludes it.
In that race, the decision, event, and supervisor side effect already exist, but an unfixed kernel can discard the reply and restart the syscall.

| # | Fault | Resolution | Why it does not fail open |
|---|---|---|---|
| A | `NOTIF_RECV` returns `EINTR` | retry the receive | no notification was dequeued, so nothing is pending release |
| B | `ID_VALID` fails, or `RECV`/`SEND` reports the notification dead (the child exited, or a fatal signal is ending it) | drop the notification, continue | the child's syscall does not complete, and there is nothing to release to a dead or dying process |
| C | child-memory read fails, or exceeds the size cap | deny (`SEND` an errno, e.g. `EACCES`), except a network address in record-only mode, which records a `raw` allow (section 2, ADR-0019, recorded 2026-07-23 for #26) | a fact that cannot be trusted cannot be allowed (I4). In record-only mode nothing outside the denied-and-recorded set is enforced (ADR-0010), so Leash records the untrusted network fact raw rather than deny it. The arc is fail-closed wherever enforcement is claimed (FR-9, I3, both scoped for this arc) |
| D | the `policy` engine cannot decide | impossible by construction: the engine is total and returns a decision for every fact, and deny-by-default is the base rule in enforce mode (FR-19) | there is no undecided fact |
| E | the recorder write fails | deny this action, then abort the run and tear down | no allow that the supervisor cannot record (section 3, FR-3) |
| F | an ask reaches its timeout (FR-10), or the run is unattended (FR-20) | deny | timeout-to-deny and unattended-to-deny are the specified behaviors |
| G | the supervisor process crashes or is killed | the kernel closes the notification fd, every pending and subsequent mediated syscall in the child fails (documented as `-ENOSYS` for the no-listener case), and none executes | the boundary holds by the action not taking effect. The kernel enforces fail-closed, not supervisor code that is no longer running |
| H | the decision thread hangs on a non-ask step | prevented: every non-ask step is bounded (section 1), and the only unbounded wait is the ask, which has a timeout (case F) | there is no unbounded blocking point outside the ask |
| I | a non-fatal signal to the child cancels a received notification before the supervisor's reply is delivered, restarting the syscall | prevented on the pre-`SEND` path by `WAIT_KILLABLE_RECV` (section 4.1). Only a fatal signal cancels there, and a child being killed does not need its action completed | pre-`SEND` cancellation cannot duplicate a supervisor-performed side effect. The distinct post-`SEND` reply-loss race on unfixed kernels is an accepted residual ([ADR-0021](../adr/0021-accept-wait-killable-recv-post-send-race.md)) |
| J | after the allow is recorded, its realization fails. The kernel refuses the `ADDFD` (for example `EMFILE` on a full descriptor table), or the broker cannot realize an `O_PATH` open. The broker refuses a fifo, device, socket, or symlink (`EOPNOTSUPP`), or the file mode refuses its read-only reopen (`EACCES`, for example a mode-000 file) | record a second event for the syscall, `deny` under `failsafe:realization` with the errno, then answer the notification with that errno and continue the loop. A create or truncate that the broker committed before the injection persists and still ticks the step clock | the agent receives an errno, never a descriptor the trace does not show. Record precedes respond on the second event, so a failed write of it is case E: the realization path sends nothing, and case E then sends a best-effort `EIO` and aborts the run. Only a failure of the notify fd on the send ends the loop |

### 4.1 Signal cancellation and double execution

Without protection, a non-fatal signal delivered to a child blocked on a notification cancels it.
The supervisor's `SEND` fails `ENOENT`, and with `SA_RESTART` the syscall restarts and re-traps as a fresh notification.
Take an allow that the supervisor realizes by performing the side effect and spoofing the return (rename, unlink, mkdir, a host-enforced connect, see [`syscalls.md`](syscalls.md) section 4).
A cancellation after the side effect but before `SEND` would re-trap the syscall and run the side effect a second time.
The trace then carries an event for a response that was never delivered.
Agents take `SIGCHLD` and timer signals routinely, so this is a normal path.

The filter is installed with `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` (ADR-0012), which makes a received notification interruptible only by a fatal signal.
Once the supervisor has `RECV`d, an ordinary signal does not cancel the notification, so the perform-then-`SEND` sequence completes.
The only interruption left is a fatal signal.
Then the child is being killed, and its syscall correctly does not complete (case B).
This is why the kernel floor is 5.19: the supervisor-executed allow is unsound below the kernel that provides this flag.

Two qualifications apply (issue #36, [`../measurements/0002-wait-killable-recv-signals.md`](../measurements/0002-wait-killable-recv-signals.md)).

First, the preflight probe validates that the kernel accepts a flag mask, not that the semantics hold.
`tests/wait_killable_recv_linux.rs` pins the semantics behaviorally.
It signals the trapped thread itself before and after `RECV`, and it checks `ID_VALID`, `SEND`, and the child's exit status.

Second, kernels before the upstream fix `cce436aafc2a` keep a narrow residual race.
The fix is "seccomp: Fix a race with `WAIT_KILLABLE_RECV` if the tracer replies too fast", merged 2025-07-25 and first released after 6.17.
If the signal wakes the tracee and the supervisor's `SEND` lands before the tracee re-acquires the notification lock, the tracee discards the delivered reply and restarts the syscall anyway.
The window is the few microseconds between the wake and the lock.
The consequence is the double-execution case this section exists to prevent, so on unfixed kernels a supervisor-performed side effect can still run twice, rarely.
Leash cannot close that race from userspace.
The floor stays 5.19, and [ADR-0021](../adr/0021-accept-wait-killable-recv-post-send-race.md) accepts the residual risk rather than claim it away.

Case G is the backstop under all the others, and it is the reason a supervisor bug cannot fail open.
Even an outright crash degrades to the kernel denying the child's next mediated syscall.
It carries one subtlety to test, not assume (NFR-5): `-ENOSYS` must not let the child fall through to an alternate code path that reaches the same effect unmediated.
The escape test kills the supervisor mid-run and confirms that the child's next `openat` and `connect` fail rather than succeed ([`escapes.md`](escapes.md)).

## 5. The ask, and the whole-tree stall

An ask blocks the decision loop until the operator answers or the FR-10 timeout denies.
The default timeout is 60 seconds, operator-configurable (slate 2).
It is long enough for a person at the keyboard and short enough to bound the stall described below.
Under ADR-0011, an ask stalls every other mediated syscall in the child tree behind it.
That is the accepted cost recorded in the ADR: the asking child is paused by design, and a sibling only sees a slow syscall.
The timeout bounds the stall, and it makes case F a finite arc rather than an indefinite hang.
In an unattended run, the ask does not queue at all and denies immediately (FR-20), so the stall happens only in attended runs.

One held syscall prompts once, however many of its accesses or operands matched ask rules (recorded 2026-08 for #30).
An `O_RDWR` open evaluated for read and for write, or a rename evaluated on source and destination, lists every ask-matched item with its matched rule.
One answer settles them all.

The prompt goes to the controlling terminal (`/dev/tty`), never to stdout, which belongs to the child.
The supervisor consumes the whole answer line, so no answer bytes wait in the child's stdin.
The timeout is a single deadline for the wait, retried against after `EINTR`, so a signal stream cannot stretch the stall.
A prompt that the supervisor cannot complete denies (case F's fail-closed reading).
That covers an unreadable terminal, a failed write, and a failed read.
Only an explicit `y` or `yes` approves, and anything else denies.

If M1 measurements show that the ask stall is a real problem on agent workloads (NFR-2, OQ-5), the recorded next step is the async-ask refinement named in the alternatives of ADR-0011.
That refinement supersedes the ADR rather than quietly threading this loop.
The async-ask path reintroduces out-of-order responses and a parked-notification cleanup arc (what happens to a parked ask when the child dies).
That is why the design defers it until a measurement justifies the complexity.
