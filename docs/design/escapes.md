# Escapes and residuals

- Status: settled (2026-07-08). The M0 spike gate, narrowed to the x86-64 leg by ADR-0014, is met, and this file froze with the design layer.
- Governs: the escape classes the design must resist, the mechanism and test that stop each, and the residual risks that are accepted and named.
- Cites: FR-1, FR-3, FR-4, FR-9, NFR-5, SR-1, SR-2, SR-3, SR-4, ADR-0002, ADR-0003, ADR-0011, ADR-0012, ADR-0013, ADR-0019, ADR-0021, ADR-0024.
  [`architecture.md`](architecture.md) defines invariants I1-I5.

This file audits the rest of the design layer.
Every other file points a residual or an escape test here.
It maps each control the design describes as enforced to the escape it stops and the test that proves it.
It names each risk the design does not defend against.
[`../CONTEXT.md`](../CONTEXT.md) defines the terms.

## 1. The discipline (SR-2, NFR-5, I5)

No control is described as enforced without a passing escape-attempt test (I5, NFR-5).
An enforcement claim is not the design saying that a boundary holds.
It is a test that shows a hostile child cannot cross the boundary.
Section 3 maps every enforced control to the escape it stops and the test that proves it.
Section 4 states every residual the design accepts, with what bounds it.

The trust model in [`architecture.md`](architecture.md) section 2 fixes the adversary.
It is the agent and every process it spawns, treated as hostile (SR-1).
It acts through prompt injection, a compromised dependency, or plain error, and it runs with the operator's privileges.
It actively tries to do what the policy forbids.
A control that nobody has red-teamed against that adversary is not enforced.

## 2. In scope and out of scope

A precise scope is the strength of the design.
Overclaiming any out-of-scope item is disqualifying, because it makes the operator trust a boundary that is not there.

In scope, and defended against with a mechanism and a test in section 3:

- A hostile child reading, writing, or connecting outside the policy: the direct case the boundary exists for.
- Child-process laundering: doing the forbidden thing from a grandchild, subshell, or helper binary spawned by the agent.
- Path tricks: symlink swaps, `..` traversal, hardlinks, `/proc/<pid>/...` and `/proc/self` self-reference, and TOCTOU on a path argument between the supervisor's check and the kernel's use.
- Alternate-syscall equivalents: reaching a mediated effect through a syscall the design failed to enumerate, or through an out-of-band submission path (`io_uring`).
- fd inheritance and passing: obtaining a file descriptor the child was never authorized for, from a parent, over `SCM_RIGHTS`, or by pulling it out of another process.
- Recorder tampering: making the supervisor block, crash, drop an event, or lose the trace, and getting a default allow when it does.

Out of scope, and not defended against (spec section 9):

- Kernel exploits and privilege escalation past the OS boundary.
  If the child gains root or breaks the kernel, the boundary Leash mediates is gone.
  Leash does not defend the kernel.
- Hardware and micro-architectural side channels.
- A malicious operator.
  Leash protects the operator from their agent, not the world from the operator.
- Covert exfiltration through channels the policy allows.
  If the policy permits `api.anthropic.com`, data can leave through it by timing or steganography.
  An allowed channel is allowed.

## 3. Escape-to-mechanism traceability

The table has one row per escape class.
The mechanism is the control that stops the escape.
The invariant is the property that the control preserves.
The escape test states what the test attempts and what it must observe (denied, recorded, or fails-closed).
No claim in this table is settled until its test passes (I5).
Where a control leans on a residual, the residual is in section 4 and the row says so.
Two long mechanisms, for recorder tampering and cgroup escape, are in sections 3.1 and 3.2.

| Escape | Mechanism that stops it | Invariant | Escape test (what it attempts, what must be observed) |
|---|---|---|---|
| Child-process laundering (do the forbidden thing from a grandchild) | The seccomp filter is inherited across `fork`, `clone`, `clone3` and preserved across `execve` unconditionally. The process-creation family is mediated only to record and to let policy forbid spawning, not to preserve inheritance ([`syscalls.md`](syscalls.md) section 1) | I1 | Agent spawns `bash -c` and a helper binary that each attempt a forbidden `openat` and `connect`. Both grandchildren must be mediated and denied exactly as the agent is, including a `clone` variant the design never enumerated |
| Symlink swap / TOCTOU on a path argument | Confined-broker path resolution with `openat2` against an inherited authoritative root dirfd under the ADR-0020 flag rule, then realization against retained handles, never `CONTINUE` on a pointer argument ([`syscalls.md`](syscalls.md) sections 3-4, [`notify-loop.md`](notify-loop.md) section 2) | I4 | A sibling thread swaps an allowed path to point at a forbidden target between the supervisor's read and the broker's commit. The retained handle must keep the effect on the resolved-beneath target |
| `/proc` self-reference (`/proc/self/cwd`, `/proc/<pid>/root`, `/proc/<pid>/fd/N`) | Confined-broker resolution uses `RESOLVE_NO_MAGICLINKS` under every anchor. `RESOLVE_BENEATH` (every anchor except `/`, ADR-0023) rejects escaping routes to `/proc`, and the `/` anchor relies on the magic-link refusal alone ([`syscalls.md`](syscalls.md) section 4) | I4 | Child reaches for a forbidden file via `/proc/self/cwd/../secret` and `/proc/<pid>/fd/N`. Resolution must refuse the magic link, and the access must be denied, not silently followed |
| Alternate-syscall equivalent for one filesystem effect (`open` vs `openat` vs `openat2`) | All path-introducing variants are in the mediated set on every supported arch, decided identically at the path-introducing syscall ([`syscalls.md`](syscalls.md) section 3.1) | I1, I4 | Child opens the same forbidden path via `open`, `openat`, and `openat2` in turn. Each must produce a mediated event and the same deny |
| Access-mode confusion on an `O_PATH` open (`O_PATH \| O_WRONLY` on a file whose reads are denied) | For `open` and `openat`, the fact and the broker use only the bits `O_PATH` honors, so the open is judged as the `read` it is. `openat2` refuses the combination with `EINVAL`, as the kernel does. The broker masks the flags again, so a stray `O_CREAT` or `O_TRUNC` has no effect ([`syscalls.md`](syscalls.md) section 3.1) | I4 | With reads of `{workspace}/.env` denied and workspace writes allowed, the agent opens `.env` with `O_PATH` plus `O_WRONLY`, `O_RDWR`, and `O_WRONLY \| O_CREAT \| O_TRUNC`. The read-deny rule must deny each and record it with `access: ["read"]`. `openat2` with `O_PATH \| O_WRONLY` must fail `EINVAL` (`escape_o_path_with_write_access_bits_cannot_bypass_a_read_deny`) |
| Realization failure after a recorded allow (the kernel refuses the `ADDFD`, or the `O_PATH` substitute refuses the object's kind or cannot reopen it for reading) | The supervisor records the failure as a second `failsafe:realization` deny with the errno before it answers the agent. A failed write of that record is case E: the realization path sends nothing, then case E sends a best-effort `EIO` and aborts the run. Otherwise the loop goes on. A create or truncate committed before the injection persists and ticks the step clock ([`notify-loop.md`](notify-loop.md) section 4 case J) | I2, I3 | With the agent's descriptor table full, a read open and an `O_CREAT` open each fail `EMFILE`. The trace carries the `allow` then the `EMFILE` deny for the same fact, the created file persists, and the agent's next syscall is served (`enforce_survives_an_addfd_the_kernel_refuses`, `enforce_survives_a_refused_addfd_after_a_create`). An `O_PATH` open of a fifo and of an `O_NOFOLLOW` symlink each fail `EOPNOTSUPP` with the `allow` then the `EOPNOTSUPP` deny in the trace (`enforce_o_path_of_a_fifo_or_symlink_is_recorded_as_a_realization_failure`). As a non-root agent, an `O_PATH` open of a mode-000 file fails `EACCES` the same way (`enforce_o_path_of_an_unreadable_file_is_recorded_as_a_realization_failure`). Unit tests show that the realization path sends nothing when the second event cannot be written, and that an `O_PATH` socket or device is refused `EOPNOTSUPP` |
| `io_uring` out-of-band I/O submission | `io_uring_setup` (and thus `io_uring_enter`, `io_uring_register`) is denied and recorded in both modes. The trap records the attempt, then refuses it, so the ring never opens an unmediated I/O path (SR-4, [`syscalls.md`](syscalls.md) section 5) | I3 | Child calls `io_uring_setup`. The attempt must appear as an event, and the call must fail with an errno, in enforce and in record-only, so no ring I/O ever bypasses the mediation surface |
| `clone3` into another cgroup, and in-flight AIO across a freeze (snapshot runs only) | `clone3` is answered `ENOSYS` before its struct is read, recorded as `snapshot:clone3`, so `CLONE_INTO_CGROUP` is unreachable without a racy flag check. `io_setup` and `io_submit` are trapped and answered `ENOSYS`, recorded as `snapshot:aio`, so no I/O is in flight when the freezer stops tasks (ADR-0024 decisions 7 and 8) | I3 | In a snapshot run, raw `clone3`, `io_setup` and `io_submit` each fail with `ENOSYS` and appear as events. `fork`, `posix_spawn` and `sh -c 'true &'` still work. Without snapshots, both syscalls behave as before |
| Alternate network path (`connect` vs `sendto` on an unconnected socket) | `connect`, `bind`, and destination-bearing `sendto` are mediated. A constrained allow executes in the confined broker on a duplicate of the actual child socket and once-copied pointer inputs, never `CONTINUE` ([`syscalls.md`](syscalls.md) section 3.5, ADR-0020) | I4 | Child sends to a forbidden host both via `connect` then write and via `sendto` on an unconnected socket. Both must be mediated and denied against the host allowlist. `sendmsg` to an unconnected socket is the residual in section 4 |
| Foreign-ABI / arch-confusion entry (x32, 32-bit `int 0x80`) | The filter pins `AUDIT_ARCH_*` and also denies any syscall number with `__X32_SYSCALL_BIT` (bit 30) set, so an x32 number is never read against the x86-64 table. The arch pin catches the 32-bit path ([`syscalls.md`](syscalls.md) section 5) | I1, I3 | Child issues an x32 syscall (arch reports x86-64, bit 30 set) and a 32-bit `int 0x80` call. Both must be denied and recorded, never dispatched against the native table |
| fd inheritance at spawn | Child closes every file descriptor not on its allowlist immediately before `execve` ([`architecture.md`](architecture.md) section 5.2 step 6) | I1 | Supervisor leaks an extra fd to a forbidden resource into the child. After exec, the child must find that fd closed and unable to reach the resource |
| fd passing by pulling one out of another process (`pidfd_getfd`) | `pidfd_getfd` is denied outright in v1, in both modes, as a member of the denied-and-recorded set (SR-4, ADR-0019, [`syscalls.md`](syscalls.md) sections 3.4 and 5). Its argument is a pidfd (a mutable fd-table index), not a scalar pid, so it is not `CONTINUE`-safe, and an imported fd is I/O the trace cannot attribute. A sound in-tree form is deferred | I1 | Child obtains a pidfd for an out-of-tree process and calls `pidfd_getfd` to steal its fd. The call must be denied and recorded, in record-only as well as enforce |
| Cross-process laundering via `ptrace` / `process_vm_*` | Mediated on tree membership. The supervisor tracks the live child tree from the `fork`/`clone`/`clone3` events it already observes, and denies when the target pid is outside the tree. The pid is a kernel-trusted scalar register, so the decision is `CONTINUE`-safe ([`syscalls.md`](syscalls.md) section 3.4) | I4 | Child `ptrace`s and `process_vm_writev`s an out-of-tree process to make it perform a forbidden action. Both must be denied, while in-tree use (agent tracing its own subprocess) is allowed. The pid-reuse window is the residual in section 4 |
| Recorder tampering / blinding the supervisor | In enforce mode, an implicit, first-ranked seccomp deny (`implicit:state_root`) and a sibling deny (`implicit:supervisor_proc`) keep the child away from the state directory and the supervisor (section 3.1). The recorder is the single writer of the trace (ADR-0002). Record precedes respond, so an unrecordable allow becomes a deny and an abort. On any recorder-write failure the run fails closed ([`notify-loop.md`](notify-loop.md) sections 3-4 case E) | I2, I3 | Child attempts to open, write, delete, or race the trace and the state directory. Every attempt in enforce mode must be denied, and a forced recorder-write failure must abort the run rather than release an unrecorded action. Record-only trace protection is the residual in section 4 |
| Supervisor death (crash or kill) as a way to shed mediation | The kernel closes the notification fd when the supervisor dies. Every pending and subsequent mediated syscall in the child then fails (documented `-ENOSYS` for the no-listener case). The kernel enforces this, not supervisor code that is no longer running ([`notify-loop.md`](notify-loop.md) section 4 case G) | I3 | The supervisor is killed mid-run. The child's next `openat` and `connect` must fail rather than fall through to an alternate code path that reaches the same effect unmediated |
| Signal-cancellation double execution before `SEND` | The filter is installed with `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` (ADR-0012), so before `SEND` only a fatal signal can cancel a received notification. ADR-0021 accepts the distinct post-`SEND` reply-loss race ([`notify-loop.md`](notify-loop.md) section 4.1 case I) | I3 | A non-fatal signal (SIGCHLD, a timer) is delivered to a child while the supervisor holds a received notification. Before `SEND`, the notification must stay valid, and no restarted notification may appear |
| Cgroup escape (direct `cgroup.procs` write, `CLONE_INTO_CGROUP`, planting a sibling run cgroup, editing the run lock) | `clone3` is answered `ENOSYS` before its argument struct is read, and a snapshot run adds the implicit `implicit:cgroup` deny, the trapped metadata calls, and the overlap refusal (section 3.2, ADR-0024 decisions 4 and 5, ADR-0025) | I1, I5 | Child opens, lists and `O_PATH`-opens every control file of its own and its parent cgroup, `mkdir`s a fake `leash-<id>` sibling, `rmdir`s, `chmod`s, `chown`s and `utimensat`s the run cgroup, and `setxattr`s and `removexattr`s `user.leash.lock`, also through raw `setxattrat`, `removexattrat` and `file_setattr`. Each must be denied, recorded as `implicit:cgroup` (the raw calls as `snapshot:xattrat` with `ENOSYS`), and leave the child in the run cgroup. A cgroup2 mount made after the run started must be denied by its filesystem type (`tests/snapshot_integrity_linux.rs`). A policy with write over `/sys/**`, the state root, or a missing path whose anchor covers either is refused before spawn. Raw `clone3` fails `ENOSYS` |
| Freezer evasion (nested seccomp listener parks a thread) | The attempt fails with `EBUSY`, because Leash's listener is already in the agent's filter chain, and the kernel refuses `SECCOMP_FILTER_FLAG_NEW_LISTENER` when the chain already has one ([`snapshot.md`](snapshot.md) section 2, ADR-0024). The test is `an_agent_cannot_install_its_own_notify_listener_under_leashs` in `tests/capture_barrier_linux.rs`. A freeze that still does not reach `frozen=1` within its bound aborts the run closed and kills the whole cgroup (ADR-0024 rules 10-11) | I3 | Child attempts to install its own seccomp listener. The attempt must fail with `EBUSY`, and a freeze that does not complete within its bound must abort the run closed with no step event written |
| Legacy AIO in flight across a capture | `io_setup` and `io_submit` are denied and recorded in a snapshot run, because the freezer stops tasks, not in-flight I/O (ADR-0024 rule 8, SR-4) | I3 | Child calls `io_setup` and `io_submit` while a capture is pending. Both must be denied and recorded as events, and no I/O may be in flight at the boundary |
| Rewind on a hostile store (forged manifest or objects) | `leash rewind` implements ADR-0024 rules 16 and 20 ([`snapshot.md`](snapshot.md) section 5). It validates every manifest path, applies changes with `openat2` and `RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS` from a workspace directory handle, writes a temporary file and renames it, hashes the bytes it writes, refuses root, and refuses a store that does not match `--expect`. At-rest forgery without `--expect` is a residual in section 4 | I1, I5 | A manifest that carries an absolute path, a `..` component and a symlink pointing outside the workspace is fed to rewind. Rewind must write nothing outside the workspace, and it must refuse a store whose digest differs from `--expect` |
| Resource exhaustion (fork bomb, fill the upper layer) | This row applies to the overlay backend, which is not implemented. An upperdir size limit backstops the snapshot mechanism. Hitting it resolves per fail-closed: the run stops rather than the host filling ([`snapshot.md`](snapshot.md) section 6) | I3 | Child runs a fork bomb and a fill-the-upper loop. The run must stop at the limit fail-closed, and the host disk must not be exhausted |
| Rename / hardlink race on the overlay (smuggle content past a snapshot boundary or misattribute a diff) | ADR-0022 requires a whole-tree capture barrier, broker and asynchronous-I/O quiescence, and exclusive ownership. The capture barrier is implemented. The overlay backend is not implemented, and adversarial validation of this race is pending ([`snapshot.md`](snapshot.md) sections 1, 6) | I1, I5 | Child races capture with cross-layer renames and hardlink games to hide content from a snapshot or make diff read a rename as an unrelated create-plus-delete. Capture, rewind, and diff must interpret the write-layer semantics correctly at the overlay level. Existing-descriptor and shared-mapping timing gaps and the ownership contract are residuals in section 4 |
| Unenumerated policy-relevant syscall (the default-allow residual) | The Landlock backstop independently catches filesystem and network effects, and it does not depend on the enumeration being complete (ADR-0003). Process creation cannot escape mediation, because inheritance is automatic (I1). The enumeration is a tier:2 review surface with `strace`-based coverage tests ([`syscalls.md`](syscalls.md) section 6) | I1 | An `strace`-based coverage run over a real agent workload must surface any policy-relevant syscall that reaches the kernel unenumerated. A forbidden filesystem or network effect attempted through such a syscall must still be caught by Landlock. The host-egress dimension is the residual in section 4 |

### 3.1 The state-root deny

In enforce mode, the seccomp layer denies the child access to the state directory (FR-3, FR-21).
The deny is implicit and first-ranked, with matched id `implicit:state_root`, and it is evaluated before every policy rule.

- Every mediated access whose resolved path is the state root or beneath it is denied, read included.
- Removing, replacing, or altering (chmod, chown, truncate) an ancestor of the root is denied, and so is naming one as the destination of a rename or link.
  The same holds for each symlink that the operator's `--state-dir` spelling traversed, so nobody can swap away a link that leads to the root.
- Leash canonicalizes the root once before any process exists.
  An enforce run cannot be built without it, and it must be valid UTF-8.
- Matching is by path component on the identity read back from the opened handle, so Leash judges a symlink into the root by where it lands.
- Exec is decided on the spelled path, its lexical normalization, and the supervisor's resolution of it.
  Exec is denied when any of the three is beneath the root.
- A sibling rule, `implicit:supervisor_proc`, denies every path under `/proc/<pid>/` (`task/*` included) of the supervisor and of its broker.
  The broker closes every inherited descriptor except its socket and anchors.
  Neither the trace descriptor nor the supervisor memory is reachable through `/proc`.
- Landlock backs the deny up only where no policy grant overlaps the state root, because its grants never subtract (ADR-0024).
  Where no grant overlaps, Landlock denies reads too.
- `mknod` and `mknodat` are not mediated ([`syscalls.md`](syscalls.md) section 6).
  Only that Landlock backstop holds back creating a node there (section 4).

### 3.2 The snapshot-run cgroup and metadata denies

- Leash answers `clone3` with `ENOSYS` before it reads the argument struct.
  This closes `CLONE_INTO_CGROUP`, and it is the real control.
  A directory descriptor on a cgroup can still be obtained through `open_tree` or descriptor passing, which no path check sees (ADR-0024 decision 4).
- A snapshot run also adds an implicit, first-ranked deny, matched id `implicit:cgroup`.
  It covers every cgroup2 mount in the supervisor's mount namespace.
  The supervisor reads the mounts from `/proc/self/mountinfo` once before any process exists and keeps them as canonical paths.
  It also covers every object on a cgroup2 filesystem, judged by the `fstatfs` type of the handle the broker pinned.
  A bind mount of a cgroup directory, or a hierarchy mounted after the run started, is therefore denied whatever its path.
- Every mediated access whose resolved path is a mount or beneath it is denied, read included.
  That covers open, list and `O_PATH` stat-open of `cgroup.procs`, `cgroup.freeze`, `cgroup.kill`, the run cgroup and its parent.
  It also covers `mkdir` of a planted `leash-<id>` sibling, `rmdir`, `chmod`, `chown`, and every rename or link into it.
- Leash denies removing, replacing, or altering (chmod, chown, truncate) a strict ancestor of a mount the same way.
  It also denies naming one as the destination of a rename or link.
- Landlock has no right for `chmod`, `chown`, xattrs or timestamps.
  A snapshot run therefore additionally traps `setxattr`, `lsetxattr`, `removexattr`, `lremovexattr`, `utimensat`, `utimes`, `utime`, `futimesat`, `fchmodat2` and `lchown`.
  The broker realizes these on a retained handle after the same decision.
  The descriptor forms `fchmod`, `fchown`, `fsetxattr`, `fremovexattr` and a null-path `utimensat` are decided on the descriptor's target and continued.
  The filter of a run without snapshots is unchanged.
- `setxattrat`, `removexattrat` and `file_setattr` name a path with no open, and no C library calls them yet.
  Leash answers them `ENOSYS` and records them as `snapshot:xattrat`.
  An unlisted number would pass the filter untabled, and on a kernel that has these calls it would set `user.leash.lock` with no open (ADR-0025).
- The Landlock backstop for writes is the overlap refusal.
  The run refuses before spawn, and before any run directory exists.
  It refuses when a grant with write, truncate, make, remove or refer rights covers the state root or a cgroup2 mount, or lies beneath one.
- The check judges the anchors that Landlock really opens.
  A grant on a path that does not exist is anchored at its deepest existing ancestor.
  So `~/.local/state/mytool/**` with no `mytool` grants write on `~/.local/state`, and `/scratch/**` with no `/scratch` grants write on `/`.
  The check also compares anchors with the protected paths by `(st_dev, st_ino)` along their ancestor chains, which catches a bind mount alias ([`snapshot.md`](snapshot.md) section 2, ADR-0024 decision 5).

## 4. Accepted residuals

Each item is a risk the design does not fully close.
It states why Leash accepts the risk or cannot avoid it, and what bounds it.
A sibling file promises each one, and this section consolidates them in one place.

ADR-0020 realizes network operations on a duplicate of the child's actual socket, made with `pidfd_getfd`.
The confined broker operates on the same open file description, so socket type, protocol, options, status, and binding state are preserved.
Destination-bearing UDP `sendto` has no Landlock port backstop on the supported ABI range.
The seccomp decision plus the confined broker enforce it.
Leash rejects suffix hostname policies before enforce spawn, rather than accept an unprovable match.

- Post-`SEND` reply loss can double-execute a supervisor-realized side effect on an unfixed kernel.
  On kernels without upstream fix `cce436aafc2a`, a signal can wake the tracee and race with `SEND`, so the tracee discards an already-delivered reply and restarts the syscall ([`notify-loop.md`](notify-loop.md) section 4.1, ADR-0021).
  What bounds it: `WAIT_KILLABLE_RECV` closes cancellation before `SEND`, the remaining window is the few microseconds between signal wakeup and notification-lock reacquisition, and kernels that carry the fix close it.
- Host-level TCP egress has no kernel backstop.
  Landlock's network rules are port-based, so they cannot enforce a host allowlist ([`syscalls.md`](syscalls.md) section 3.5, [`policy.md`](policy.md) section 6, ADR-0013).
  The seccomp decision enforces host identity, and the confined broker realizes it on a `pidfd_getfd` duplicate of the child's actual socket.
  What bounds it: the design treats the seccomp enumeration for the network family as security-critical and draws it most conservatively.
  This is the one dimension where the enumeration must be complete on its own.
- UDP destination ports have no Landlock backstop on the supported ABI range.
  ADR-0020 realizes destination-bearing `sendto` in the confined broker on the actual child socket, so the seccomp decision controls the copied host and port without a pointer race.
  The available Landlock network ABI handles TCP ports only.
  What bounds it: `sendto` is in the security-critical enumeration, unsupported address families and over-cap payloads fail closed, and Leash stamps the residual in run metadata.
- Hostname rules resolve names at the supervisor, and names move.
  The supervisor matches a hostname rule by resolving the rule's name itself and comparing the child's kernel-trusted destination IP against the resolved set ([`policy.md`](policy.md) section 2.2).
  A CDN that rotates addresses between the cache refresh and the connect can make a legitimate connect miss the allowlist.
  One IP that serves several hosts can let a connect reach a co-hosted service on an allowed address.
  What bounds it: the child's own resolver is never trusted, and a false miss fails closed (denied, visible, retryable).
  The co-hosting exposure requires the allowed host to actually share the address and the port.
- `sendmsg` to an unconnected socket is not conditionally trappable.
  The BPF filter sees only register arguments.
  The destination of `sendmsg` lives in `msghdr.msg_name` behind the message pointer.
  The filter therefore cannot condition on it without trapping every `sendmsg`, a hot-path cost on connected-socket data traffic ([`syscalls.md`](syscalls.md) section 3.5).
  What bounds it: v1 mediates the connection boundary at `connect`, `bind`, and `sendto`, and widening to all `sendmsg` is a tier:2 change if a workload sends to unconnected sockets that way.
- Pid reuse in the tree-membership check.
  Leash decides `ptrace` and `process_vm_*` on whether the target pid is in the supervisor's tracked tree ([`syscalls.md`](syscalls.md) section 3.4).
  The kernel can reuse a pid between the supervisor's bookkeeping and the kernel's use of it.
  What bounds it: the pid is a kernel-trusted scalar taken at trap time, the supervisor rebuilds the tree from observed `fork`/`clone`/`clone3` events, and the window is narrow.
  Closing it fully would need pidfd-based identity, which is deferred with `pidfd_getfd`.
- Record-only trace fidelity under a racing child.
  In record-only mode every allow is realized with `CONTINUE` (ADR-0017), so the kernel re-reads pointer arguments at execution time.
  A deliberately racing sibling thread can swap a path between the supervisor's bounded read and the kernel's use.
  The child's own trace then misdescribes that argument ([`syscalls.md`](syscalls.md) section 4, [`notify-loop.md`](notify-loop.md) section 3).
  What bounds it: the recorded value is the once-read trap-time value and is never re-read (I4 on the recording side), and no enforcement claim rests on it, because record-only makes none.
  In enforce mode the allow-realization rule applies in full, and the escape test for the TOCTOU row in section 3 holds.
- An undecodable network address leaves the destination unnamed in record-only.
  A `sockaddr` that the supervisor cannot read within its 128-byte cap, or cannot decode, yields no trusted destination.
  In record-only mode, Leash records the event as `raw` and the syscall continues, rather than being denied (ADR-0019, [`notify-loop.md`](notify-loop.md) sections 2 and 4).
  A child can trigger this deliberately by passing a short or exotic `sockaddr`, so the trace can carry a network attempt whose destination it cannot name.
  What bounds it: the attempt is still recorded, so the trace is incomplete in one field rather than silently missing an action.
  The child gains no reach it did not already have in a mode that enforces nothing (ADR-0010).
  In enforce mode, where Leash claims the boundary, the same arc denies fail-closed.
- A non-IP socket address family carries no typed network fact.
  The `sockaddr` parse decodes `AF_INET` and `AF_INET6` only.
  Every other family takes the same arc as an undecodable address.
  `AF_UNIX` is the main case (dbus, `docker.sock`, nscd, X11 - routine traffic under an agent).
  Record-only mode records it as `raw` and continues, and enforce mode denies it fail-closed ([`syscalls.md`](syscalls.md) section 3.5, ADR-0019).
  What bounds it: Leash still records a local-socket `connect` or `bind` as an attempt with the syscall named.
  The host allowlist this family exists to enforce is an IP-level boundary, and an `AF_UNIX` address carries no operand for it.
  The cost is real and falls on the enforce side.
  Until the parse grows a typed local-socket fact, enforce mode denies routine `AF_UNIX` use.
  Widening the parse is therefore a prerequisite of that mode, not an optional refinement.
- Record-only state protection is not established by same-uid permissions.
  Ordinary record-only trace protection retains the FR-21 residual.
  Snapshots exist only in enforce mode (ADR-0024), where the implicit state-root deny protects them during the run.
- The state-root deny is a path decision with named gaps.
  Each of these is a residual of the implicit deny, not a control:
  - Exec is decided at trap time on the resolved spelling of the path, not on an opened handle, so a swap of a symlink or directory after the check is a residual.
    Exec of a file the agent cannot create under the root reads nothing from it anyway.
    The resolution uses the supervisor's view of the filesystem, which equals the agent's unless the agent changed its root.
  - `mknod` and `mknodat` are not mediated, and they create regular files and FIFOs as well as device nodes.
    A node planted where a policy grant overlaps the root is held back only by Landlock where no grant overlaps.
    A pre-created `report.txt` breaks the `create_new` of the report and fails the run closed.
  - A hard link into the store that existed before the run is the same inode under a name outside the root, and the deny matches names, not inodes.
  - On a case-insensitive filesystem, a differently cased spelling would resolve to the root.
    The identity read back from the handle is expected to be the stored case, but this is unverified.
  - A path under the root that exists answers `EACCES`, and one that does not exist answers `ENOENT`, because the path is resolved before it is judged.
    An agent can therefore learn whether a name under the root exists (an existence oracle).
- At-rest forgery without `--expect`.
  Snapshots at rest are ordinary files owned by the operator, so any process that runs as that uid between runs can rewrite them, including a later record-only agent.
  Content hashes detect corruption, not forgery, because a rewritten manifest with matching new objects passes them (ADR-0024 rule 15).
  What bounds it: step events carry manifest digests, `run_end` carries a chain head printed at run end, `leash rewind --expect <digest>` refuses a mismatch, and rewind confines every write beneath the workspace.
  The ADR-0022 custodian would close it and is deferred.
  - A forged store without `--expect` can set ACLs, including named entries and a directory default ACL that governs files created later.
    This stays inside the workspace and is no stronger than a forged mode.
- Single-layer reads of the store under a read grant.
  A read-only policy grant (read or execute rights) that overlaps the state root or any cgroup2 mount is allowed.
  Leash stamps it into the trace as the residual `landlock:snapshot_store_read_overlap` in `landlock_residuals`, once per run.
  Only the seccomp layer denies those reads (ADR-0024 rule 5).
  What bounds it: the implicit first-ranked deny still covers every read, and the overlap is visible in the trace.
- Metadata-only calls on the state root can deny a rewind but not forge one.
  Outside a snapshot run, `fchmodat2`, `utimensat` and xattr calls are unmediated and outside Landlock (ADR-0024).
  In a snapshot run, the path forms are mediated and decided on the resolved identity, so the `implicit:state_root` and `implicit:cgroup` denies cover them.
  The descriptor forms (`fchmod`, `fchown`, `fsetxattr`, `fremovexattr`, a null-path `utimensat`) are decided on the descriptor's target at trap time and then continued.
  The supervisor judges them on the path that the `/proc/<pid>/fd/<n>` link spells and on what the descriptor is.
  It duplicates the descriptor with `pidfd_getfd`, reads its `fstatfs` type and `(st_dev, st_ino)`, and closes the duplicate.
  A cgroup2 object or the state root directory is therefore denied whatever the link says, which covers a bind mount alias.
  Both the path and the filesystem type are checked, so the fd-form residual narrows to a race.
  A sibling thread can `dup2` another descriptor onto `<n>` between the readlink, the duplicate and the `CONTINUE`, so the judged object and the acted-on object can differ.
  Only the state root directory itself is known by identity, and the deny judges an object beneath it by its path.
  A descriptor on an anonymous target (`pipe:[N]`, `socket:[N]`, `/memfd:name (deleted)`) is judged as that path and is usually denied, which is a compatibility cost.
  What bounds it: no descriptor on a state-root or cgroup2 file can be opened from inside the tree, because the open is denied.
  The descriptors a sibling can swap in are therefore on files the agent can already write.
  Such a descriptor can still arrive another way.
  `open_tree` yields an `O_PATH` descriptor, which these calls refuse with `EBADF` (unverified on Linux 6.13 and later).
  An out-of-tree helper can pass one over a socket, which is the helper residual below.
  The calls change metadata, not content or names, so a rewind can fail or be noisy, but a forged snapshot cannot result from them (ADR-0025).
  A cgroup2 hierarchy mounted after the run starts is not in the path rule's mount set, but the filesystem type of its pinned handle denies an object on it.
  An unprivileged agent cannot mount one.
- Metadata reads of the state root are unmediated.
  `stat`, `readlink` and `inotify_add_watch` are not covered by the implicit state-root deny (ADR-0024 rule 3).
  What bounds it: the deny covers every open and every mutation, so nobody can read or change content through them.
  The deny matches by path identity, so a second mount of the same directory is also a residual.
- Out-of-tree helper reached through an allowed channel.
  A process outside the run's tree, reached through a channel the policy allows, is neither frozen nor confined by the run's Landlock domain.
  The channel can be policy-allowed localhost TCP, or `sendmsg` to an unconnected socket, which is already a residual above.
  Such a helper can read or write the store during the run, because the implicit deny and the freezer apply only to the run's tree (ADR-0024 Consequences).
  What bounds it: the operator's policy decides which channels exist.
  The operator can check a store against a held digest (`--expect`), and rewind confines every write beneath the workspace.
- Existing-descriptor and shared-mapping writes do not necessarily drive step timing.
  Event quiescence cannot establish a consistent capture.
  ADR-0022 requires a whole-cgroup freeze, broker quiescence and a verified strategy for outstanding asynchronous mutation before capture.
- External workspace writers are outside the exactness contract.
  The operator must stop editors, build daemons, shared mappings and writes through hard-link aliases during run and rewind.
  A Leash lock excludes other Leash operations only.
  Leash neither enforces nor reliably detects external-writer exclusion, so exactness is conditional on ownership.
- Freezer support is insufficient without containment and I/O quiescence.
  Child migration, control-plane writes, pending broker operations and legacy asynchronous I/O can invalidate the barrier.
  ADR-0022 requires explicit prevention or verified draining, bounded freeze completion, whole-tree shutdown, and failure tests before any exactness claim.
  ADR-0024 specifies these controls for snapshot runs, which are restricted to enforce mode, and the supervisor implements them.
  `leash run --snapshots` turns them on.
- `truncate` has no Landlock backstop below ABI 3.
  The dedicated `FS_TRUNCATE` right arrived at Landlock ABI 3 (Linux 6.2), above the kernel floor of ABI 2 ([`syscalls.md`](syscalls.md) section 3.2, degrade table in [`architecture.md`](architecture.md) section 5.1).
  What bounds it: where the running ABI lacks the right, the seccomp layer mediates `truncate`, and Leash stamps the missing backstop into the trace as a residual, per ADR-0013.
  The boundary still holds on the seccomp layer.
- The ask prompt shares its terminal with the child.
  The attended ask prompts on the controlling terminal ([`notify-loop.md`](notify-loop.md) section 5).
  The child can write lookalike text to that same terminal, so an operator can read a spoofed prompt or misattribute a real one.
  What bounds it: a lookalike line is only text and cannot realize an allow.
  An allow happens solely when the supervisor's own prompt path collects an explicit approval while a syscall is actually held.
  The real prompt names the exact action and its matched rule, so an unexpected request is visible as such.
  Unattended runs never prompt at all (FR-20).
- The caller's `openat2` restrictions are best-effort under a concurrent swap.
  In enforce mode, the supervisor honors `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS` and `RESOLVE_NO_XDEV` by resolving the caller's spelling once more, separately from the broker's pinned open ([`syscalls.md`](syscalls.md) section 4).
  An agent that swaps a path component between the two resolutions can get an open that its own restriction would have refused.
  What bounds it: the restrictions only narrow the caller's own spelling and add no authority.
  The object opened is always the one the policy judged and pinned, and the agent that swaps the path is the same agent that set the restriction.
  The check also runs in the supervisor outside the broker's deadline, so a hung mount on the path can stall the loop (tracked in issue #62).
- The default-allow enumeration residual.
  A policy-relevant syscall absent from the mediated set passes unmediated ([`syscalls.md`](syscalls.md) section 6).
  What bounds it: in enforce mode, the Landlock backstop independently catches filesystem and network effects, and it does not depend on a complete enumeration (ADR-0003).
  Process creation cannot escape because filter inheritance is automatic (I1).
  The enumeration is reviewed as a tier:2 surface with `strace`-based coverage tests over a real workload.
  The one dimension Landlock cannot backstop is host-level egress (first residual above), which is why the design draws the network family most conservatively.

## 5. Coverage check

Every security requirement is addressed.
Every enforcement claim has a home in section 3 or an entry in section 4.

- SR-1 (treat the agent and all descendants as hostile) is the adversary fixed in section 1 and in [`architecture.md`](architecture.md) section 2.
  Every row in section 3 red-teams against it.
- SR-2 (resist the enumerated escape classes, each control mapping to tests) is the whole of section 3.
  Child-process laundering, symlink and TOCTOU, `/proc` self-reference, alternate-syscall equivalents (`open`/`openat`/`openat2`, `io_uring`, `connect`/`sendto`), fd inheritance and passing, and recorder tampering each have a row with a mechanism, an invariant, and a test.
- SR-3 (do not rely on any control the child can disable) holds because every mechanism rests on a kernel-enforced property.
  These are filter inheritance (I1), the Landlock backstop and its degrade table, kernel-driven fail-closed on supervisor death (I3), and the arch pin.
  Where a dimension has no kernel backstop (host egress, record-only trace, sub-ABI `truncate`), section 4 names it and does not claim it as enforced.
- SR-4 (deny unmediated I/O paths in both modes: `io_uring_setup` and `pidfd_getfd`) is the `io_uring`, `pidfd_getfd`, and foreign-ABI rows of section 3, and the denied-and-recorded set of [`syscalls.md`](syscalls.md) section 5.
  The snapshot-run `clone3` `ENOSYS` and legacy AIO denials have their own rows in section 3.
- NFR-5 (no control described as enforced without a passing escape test) is the discipline of section 1 and the test column of section 3.
  An untested claim is not an enforcement claim.

The design is complete and honest on the security axis only when the section 3 tests pass.
No control is claimed as enforced before its test passes (I5).
