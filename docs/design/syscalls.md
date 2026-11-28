# Mediated syscalls

- Status: settled (slate 2 closed 2026-07-08)
- Governs: which syscalls the seccomp filter mediates, denies, or passes through, and how each allowed one is realized safely.
- Cites: FR-2, FR-4, FR-15, FR-19, NFR-3, SR-2, SR-3, SR-4, ADR-0003, ADR-0006, ADR-0010, ADR-0011, ADR-0012, ADR-0013, ADR-0019.
  [`architecture.md`](architecture.md) defines invariants I1, I3, I4, and I5.

This file fixes the mediation surface.
It lists the exact sets of syscalls that are mediated, denied, or allowed to run unmediated.
It also gives the rule for how Leash carries out an allowed mediated syscall without opening a TOCTOU window.
[`notify-loop.md`](notify-loop.md) describes the protocol that drives these decisions.
[`escapes.md`](escapes.md) lists the escape tests that each choice must survive.
[`../CONTEXT.md`](../CONTEXT.md) defines the terms.

## 1. Three sets, one default

The seccomp filter sorts every syscall into one of three sets:

- Mediated: the filter returns `SECCOMP_RET_USER_NOTIF`.
  The child blocks, and the supervisor decides (allow, deny, or ask) and records an event (FR-2, FR-4).
- Denied and recorded: the filter routes these to `SECCOMP_RET_USER_NOTIF` like a mediated syscall.
  The supervisor's decision is an unconditional deny, written to the trace before it refuses the call.
  This set is reserved for syscalls that establish an unmediated I/O path or enter through a foreign ABI (SR-4).
  Trapping rather than an outright `SECCOMP_RET_ERRNO` costs a round trip on these rare syscalls.
  It keeps the attempt visible in the trace, which record-only mode exists to surface (NFR-3).
  If the supervisor is down, the closed notify fd fails them closed anyway (`ENOSYS`).
- Pass-through: the filter returns `SECCOMP_RET_ALLOW`, and the kernel runs the syscall with no supervisor involvement.

The default for any syscall not named in the first two sets is pass-through.
Default-mediate was rejected.
Trapping every syscall (including `read`, `write`, `futex`, `mmap`) would serialize the child's entire execution through the single decision loop (ADR-0011).
That would destroy the always-on overhead budget (NFR-2), for no security gain over the fd-authorization model in section 2.
Section 6 states the cost of default-allow: a policy-relevant syscall that Leash failed to enumerate passes unmediated.
Only the Landlock backstop (for filesystem and network) and the enumeration-review discipline catch it.
Moving any syscall between sets is a tier:2 change and requires the escape tests in [`escapes.md`](escapes.md) (I5).

Filter inheritance is a kernel property, not something the mediated set buys.
A seccomp filter is inherited across `fork`, `clone`, and `clone3`, and it is preserved across `execve` unconditionally (I1).
The `no_new_privs` bit lets an unprivileged supervisor install the filter and makes it bind across a setuid `execve`.
It is not what makes the filter survive a plain `execve`.
A grandchild is mediated exactly as the agent is, even for a `clone` variant that Leash never enumerated.
Leash mediates the process-creation family (section 3.3) to record it and to let policy forbid spawning, never to preserve inheritance.

## 2. The fd-authorization model

Leash decides filesystem access at the syscall that introduces a path, not at every byte moved.
`openat` carries the path and the requested access mode, and that is where Leash makes the decision.
The returned file descriptor is then a capability that the child already holds a decision for.
`read`, `write`, `pread`, `pwrite`, `lseek`, `close`, and `mmap` on it are pass-through.
Mediating them would add a decision-loop round trip to the child's hot path (NFR-2) and re-decide an access already resolved at open.

The trace therefore records that a file was opened for write, not the bytes written.
Byte-level content is out of scope for the trace.
The snapshot captures the actual resulting file content anyway ([`snapshot.md`](snapshot.md)), so nothing about what the agent produced is lost.
Step detection (FR-17) uses the timestamps of mutating mediated events (open-for-write, create, rename, unlink, and the rest of section 3.2).
These are exactly the "supervisor-observed events" that FR-17 requires, and they need no per-`write` trap.

## 3. The mediated set, by family

The decision basis column states what the decision reads.
Register arguments arrive in the `seccomp_notif` as a kernel-trusted snapshot taken at trap time, so a decision on a scalar or flag argument is safe.
A pointer argument (a path, a `sockaddr`) points into child memory and is TOCTOU-prone.
Leash reads it as [`notify-loop.md`](notify-loop.md) describes and never trusts it as a bare value.
The response column states how Leash realizes an allow, and section 4 gives the rule behind it.

### 3.1 Path-introducing (returns an fd)

| Syscall | Also on ARM64 | Decision basis | Allow realized by | Landlock backstop |
|---|---|---|---|---|
| `openat`, `openat2` | yes | path + access mode (pointer) | `ADDFD`: confined broker opens the resolved path, supervisor injects the returned fd | `FS_READ_FILE` / `FS_WRITE_FILE`, or `FS_READ_DIR` for a directory |
| `open`, `creat` | no (x86-64 legacy only) | path + access mode (pointer) | `ADDFD` | same |

With `O_PATH`, the kernel honors only `O_DIRECTORY`, `O_NOFOLLOW`, and `O_CLOEXEC` besides `O_PATH` itself.
For `open` and `openat`, Leash masks off every other bit (the access mode, `O_CREAT`, `O_TRUNC`, `O_EXCL`) before it derives the access and before the broker sees the flags.
An `O_PATH` open is therefore always judged as a `read`.
Judging the raw bits would let `O_PATH | O_WRONLY` on a write-allowed but read-denied file pass as a write and hand back the readable descriptor described below.
`openat2` refuses the same combination with `EINVAL`, as the kernel does, and opens nothing.
The broker masks the flags again on its side, so a stray `O_CREAT` or `O_TRUNC` can never create or truncate.

Leash realizes `O_PATH` opens as a read-only descriptor, not an `O_PATH` one.
`SECCOMP_IOCTL_NOTIF_ADDFD` cannot inject an `O_PATH` descriptor.
The kernel looks the source up with `fget`, which rejects `FMODE_PATH` files with `EBADF` (issue #53, observed on kernel 6.8 with coreutils `mv dir existing-dir`).
`CONTINUE` is not an option, because it would make the kernel re-resolve a path that the agent can swap (ADR-0020).
So the broker reopens the same pinned object `O_RDONLY` through `/proc/self/fd`, and the supervisor injects that.
The policy already evaluated the open as a read of that object, so the substitute grants no access that the decision did not.

Leash substitutes only directories and regular files.
It refuses a fifo, device, socket, or symlink opened with `O_PATH` with `EOPNOTSUPP`.
A read-only open of those can block the broker or have side effects, and a symlink cannot be reopened without following it.
That refusal is a realization failure and is recorded like a refused `ADDFD` below.
The agent sees a descriptor that is readable where `O_PATH` would not be, and it works as a `dirfd` for the `*at` calls.
An object whose mode denies the broker a read-only open (for example a mode-000 file) fails `EACCES`, although the agent's own `O_PATH` open needs no read permission.
That refusal is a realization failure too and is recorded the same way.

An `ADDFD` that the kernel refuses (for example `EMFILE` when the agent's descriptor table is full) fails only that syscall.
The agent receives the same errno for `EMFILE`, `ENFILE`, and `ENOMEM`, and `EIO` for anything else.
The trace gets a second event for the syscall, with `failsafe:realization`, decision `deny`, and the errno the agent received.
Leash writes that event before it sends the errno, so record precedes respond here too ([`notify-loop.md`](notify-loop.md) section 4, case J).
The broker creates (`O_CREAT`) or truncates (`O_TRUNC`) before it injects the descriptor, and a refused `ADDFD` does not undo that.
The created or truncated file persists, and the step clock counts the syscall as a mutation.
Only a failure of the notify fd itself ends the loop.

### 3.2 Filesystem mutation (no fd returned)

| Syscall | Also on ARM64 | Decision basis | Allow realized by | Landlock backstop |
|---|---|---|---|---|
| `renameat`, `renameat2` | yes | source + dest paths (pointers) | confined broker performs it on retained parent handles, supervisor spoofs the return | `FS_REFER` (+ dir rights) |
| `rename` | no (x86-64) | as above | as above | as above |
| `unlinkat` | yes | path + flags (pointer + scalar) | broker-executed, spoofed return | `FS_REMOVE_FILE` / `FS_REMOVE_DIR` |
| `unlink`, `rmdir` | no (x86-64) | path (pointer) | as above | as above |
| `mkdirat` | yes | path (pointer) | broker-executed, spoofed return | `FS_MAKE_DIR` |
| `mkdir` | no (x86-64) | path (pointer) | as above | as above |
| `linkat`, `symlinkat` | yes | paths (pointers) | broker-executed, spoofed return | `FS_MAKE_REG` / `FS_MAKE_SYM` |
| `link`, `symlink` | no (x86-64) | paths (pointers) | as above | as above |
| `truncate` | yes | path + length (pointer + scalar) | broker-executed, spoofed return | `FS_TRUNCATE` (ABI 3, Linux 6.2) |

The backstop of `truncate` is the dedicated `FS_TRUNCATE` right, not `FS_WRITE_FILE` (which governs opening for write).
It is above the kernel floor (ABI 3 is Linux 6.2, and the floor is ABI 2).
Where the running ABI lacks it, the seccomp layer mediates `truncate` and Leash stamps the missing backstop as a residual, per the degrade table in [`architecture.md`](architecture.md) section 5.1 (ADR-0012, ADR-0013).

`ftruncate`, `fchmod`, and `fchown` act on an fd already decided at open, so they are pass-through.
In a snapshot run, Leash decides `fchmod` and `fchown` on the descriptor's target (see the end of section 3.3).
`chdir` and `fchdir` are pass-through too, because they change the process's cwd and mutate nothing (Landlock reachability governs traversal regardless).

Their metadata-mutating path cousins `chmod`, `chown`, `fchmodat`, and `fchownat` are mediated.
Leash decides them as a write to the target path against the existing `fs` predicate ([`policy.md`](policy.md) section 2).
They need no new vocabulary, and they deny-by-default in enforce mode like any other unmatched write (FR-19).
An in-workspace metadata change passes on the workspace base allow.
This keeps them in the trace and under deny-by-default rather than silently allowed.

### 3.3 Process creation and program execution

| Syscall | Also on ARM64 | Decision basis | Allow realized by | Landlock backstop |
|---|---|---|---|---|
| `fork`, `vfork` | no (x86-64) | none (creation itself) | `CONTINUE` (scalar decision) | none (I1 is automatic) |
| `clone`, `clone3` | yes | flags (scalar / struct) | `CONTINUE` | none (I1 is automatic) |
| `clone3`, snapshot run | yes | none (answered unread) | `ENOSYS`, recorded as `snapshot:clone3` | none |
| `io_setup`, `io_submit`, snapshot run | no (x86-64) | none (denied unread) | `ENOSYS`, recorded as `snapshot:aio` | none |
| `execve`, `execveat` | yes | binary path (pointer) | `CONTINUE`, backstopped by Landlock | `FS_EXECUTE` |

`execve` cannot be injected: there is no fd to `ADDFD`, and the exec replaces the address space.
Leash realizes the allow with `CONTINUE`, which re-reads the path from child memory.
The enforcing control for "which binaries can run" is therefore the Landlock `FS_EXECUTE` right, which the kernel checks at execution against the resolved file (SR-3).
The supervisor's decision on the read path drives the trace and any ask, and the kernel drives enforcement.
[`escapes.md`](escapes.md) states this split as a residual.

`clone3` is decided on a `clone_args` struct in child memory.
Leash reads the flag word once and decides on that value.
The enforcing property (filter inheritance) is automatic, so a flag swapped after the read cannot escape mediation.
It can at most misrecord the flags in the trace, which the notify loop bounds by reading once and recording what it read (I4).

A snapshot run (ADR-0024 decisions 7 and 8) changes two rows, and only that run.
Leash answers `clone3` with `ENOSYS` before the supervisor reads the `clone_args` struct.
The struct lives in agent memory, so a check for `CLONE_INTO_CGROUP` would race the agent rewriting it, and seccomp sees only the pointer.
C libraries fall back to `clone`, which has no cgroup argument.
Leash records the denial with the rule id `snapshot:clone3`.
Leash traps `io_setup` and `io_submit` only in a snapshot run and answers `ENOSYS`, recorded as `snapshot:aio`.
`ENOSYS` matches the `io_uring` denial and tells a caller the facility is absent, which is how libaio and glibc already handle a kernel without AIO.
The freezer stops tasks, not in-flight I/O, so no AIO context can exist.
`io_getevents`, `io_pgetevents`, `io_cancel`, and `io_destroy` need a context and fail with `EINVAL` on their own.

A snapshot run also traps the metadata calls that Landlock has no right for (ADR-0024 decision 4), and only that run.
The filter of a run without snapshots is byte for byte unchanged.

The path forms are `setxattr`, `lsetxattr`, `removexattr`, `lremovexattr`, `utimensat`, `utimes`, `utime`, `futimesat`, `fchmodat2`, and `lchown`.
They go through the same path as `chmod`.
The broker resolves the path on a retained handle, and the access is a write to the resolved identity.
The implicit denies (`implicit:state_root`, `implicit:cgroup`) rank before policy.
The broker realizes an allow, never `CONTINUE`.
The legacy time calls become one `utimensat` on the handle.
`fchmodat2` with `AT_SYMLINK_NOFOLLOW` on a symlink is refused `EOPNOTSUPP`, as the kernel does.
`lsetxattr` and `lremovexattr` on a symlink cannot be realized, because a symlink cannot be reached through its proc link without being followed.
A `user.` name gets `EPERM`, which is the kernel's own answer for that namespace, and another namespace gets `EOPNOTSUPP`.
`utimensat` and `fchmodat2` with `AT_EMPTY_PATH` and an empty path act on the object of their directory descriptor, as the kernel does.
The broker realizes them on that object's path and never continues them, because the empty string is in agent memory.

A call whose own arguments the kernel refuses before it looks at a path (an unknown flag, an xattr value over 65536 bytes) gets that errno.
Leash records it as `failsafe:unsupported_operand`, not as a failed memory read.
An xattr value of exactly 65536 bytes is read whole and stored whole.
A read of agent memory longer than its ceiling of 65536 bytes is an error, never a shorter value taken for the whole.
The value crosses the broker socket as hex, two characters a byte, because a decimal spelling of 64 KiB of high bytes is larger than the socket accepts in one packet.

`utimensat` (including `touch -h` and `AT_EMPTY_PATH`) and `lchown` on the workspace root act on the pinned root handle, because a root has no parent directory and name to act through.
A root that were a symlink would be refused rather than followed, though an anchor is canonical and never one.
`mkdir` of the workspace root answers `EEXIST`, as the kernel does, which `tar -x -C <workspace>` relies on for `.`.

The path-naming calls newer than any C library are `setxattrat` (463), `removexattrat` (466, Linux 6.13), and `file_setattr` (469, Linux 6.17).
A snapshot run traps them and answers `ENOSYS`, recorded as `snapshot:xattrat`.
Nothing calls them yet, so refusing them costs nothing.
Without a table entry, the filter would pass them, and an agent could set `user.leash.lock` on its run cgroup with no open.
The numbers are those of `arch/x86/entry/syscalls/syscall_64.tbl`, pinned in the filter tests.
Mediation can replace the `ENOSYS` later, and a kernel older than the call answers `ENOSYS` anyway, so the trace event is what shows that Leash intercepted the call.

The descriptor forms are `fchmod`, `fchown`, `fsetxattr`, `fremovexattr`, and `utimensat` or `futimesat` with a null path (`futimens`).
Leash reads the target back from `/proc/<pid>/fd/<n>`, judges it as a write to that path, and an allow continues.
Leash also duplicates the descriptor with `pidfd_getfd` and describes it with `fstatfs` and `fstat`, and it closes the duplicate before it makes the decision.
The supervisor can use `pidfd_getfd`, because SR-4 denies it only to the agent.
A descriptor on a cgroup2 filesystem (`CGROUP2_SUPER_MAGIC`) is denied as `implicit:cgroup` in a snapshot run.
A descriptor whose `(st_dev, st_ino)` is the state root directory is denied as `implicit:state_root`.
Both denials hold whatever path the link spells.
Leash therefore judges a descriptor by what it is, even when the agent reached it through a bind mount alias or its link reads back as something that nothing denies.
Only the state root directory itself is known by identity, and Leash judges an object beneath it by its path.
This is not a pointer re-read, because the object is the descriptor's, fixed when the agent opened it.
It is a time-of-check gap all the same, and [`escapes.md`](escapes.md) section 4 names it and what bounds it.
A target or a duplicate that cannot be read (the descriptor was closed meanwhile) is denied as `failsafe:memory_read`.

The filter and the run flag are checked at the start of the loop.
A trapped metadata call that reaches a run without the flag is denied and recorded as `snapshot:metadata`.
A run without snapshots keeps the filter and the trace unchanged: the AIO numbers are not in its filter.

### 3.4 Cross-process control

These calls reach into another process.
Their escape is laundering: the child manipulates a process outside the tree, which is not under the filter, and makes it perform the forbidden action unmediated (SR-2).
Landlock does not stop them.
They are mediated on tree membership.
The supervisor tracks the live child tree from the `fork`/`clone`/`clone3` events it already observes, and the decision is whether the target pid is in that set.

| Syscall | Also on ARM64 | Decision basis | Allow realized by | Deny when |
|---|---|---|---|---|
| `ptrace` | yes | target pid (scalar) | `CONTINUE` | target is outside the tree |
| `process_vm_readv`, `process_vm_writev` | yes | target pid (scalar) | `CONTINUE` | target is outside the tree |
| `pidfd_getfd` | yes | target pidfd (an fd, not a scalar pid) | denied in v1 | always, in both modes (section 5, see below) |

For `ptrace` and `process_vm_*`, the target pid is a scalar register argument, kernel-trusted at trap time, so the decision is `CONTINUE`-safe (section 4).
In-tree use (an agent running `strace` on its own subprocess) is allowed, and reaching out of the tree is denied.
The residual there is pid reuse between the supervisor's tree bookkeeping and the kernel's use of the pid, a line in [`escapes.md`](escapes.md).

`pidfd_getfd` is the fd-inheritance escape in syscall form, because it pulls a file descriptor out of another process.
Its argument is a pidfd, an index into the child's mutable fd table, not a scalar pid.
Deciding on it means resolving which process the fd names via `/proc/<pid>/fdinfo`.
Under `CONTINUE`, a sibling thread can `dup2` a different pidfd (naming an out-of-tree process) onto the same number after the check.
That is exactly the TOCTOU class that rule 1 exists to exclude, so the call is not `CONTINUE`-safe.
v1 denies `pidfd_getfd` outright, because agents rarely need it.
The sound in-tree alternative is supervisor-side execution.
The supervisor holds the child's pidfd, checks the referent, performs the `pidfd_getfd` itself, and injects the result with `ADDFD`.
Leash defers it until a real workload needs it.

"Outright" means in both modes.
ADR-0019 pinned that on 2026-07-23 by placing `pidfd_getfd` in the denied-and-recorded set of section 5, rather than treating it as a mode-scoped arc.
An imported fd names a resource that no mediated syscall decided.
Every later read or write on it is I/O that the trace cannot attribute to anything.
That is the SR-4 test, and the one exception that FR-19 carves out of record-only non-enforcement.
Leash denies it in both modes under the `sr4:pidfd_getfd` vocabulary.

### 3.5 Network

The supervisor duplicates the trapped process's actual socket with `pidfd_getfd` and passes it to the Landlock-confined broker (ADR-0020).
The broker performs `connect`, `bind`, or `sendto` against the once-copied address, and `sendto` also uses a once-copied payload and flags.
No network operation replaces the child's descriptor with `ADDFD SETFD`.
This preserves the socket's type, protocol, options, binding state, and open file description.

The supported enforce-mode address families are `AF_INET` and `AF_INET6`.
IP, CIDR, and `*` policy hosts are directly enforceable.
Exact hostnames use the supervisor's bounded address cache.
Leash rejects suffix hostname rules before it spawns an enforce child, because an IP-only `sockaddr` cannot prove which wildcard hostname the child intended.
UDP port control is a named Landlock residual on the supported ABI range.

| Syscall | Also on ARM64 | Decision basis | Allow realized by | Landlock backstop |
|---|---|---|---|---|
| `connect` | yes | `sockaddr` host + port (pointer) | confined broker operates on a `pidfd_getfd` duplicate, or `CONTINUE` for allow-all policies | `NET_CONNECT_TCP` (TCP port only) |
| `bind` | yes | `sockaddr` port (pointer) | confined broker operates on a `pidfd_getfd` duplicate, or `CONTINUE` for allow-all policies | `NET_BIND_TCP` (TCP port only) |
| `sendto` | yes | destination `sockaddr`, payload, and flags (pointers + scalars) | confined broker sends once-copied payload on a `pidfd_getfd` duplicate | none on the supported ABI range |

Network is arch-uniform.
`socket`, `connect`, and `bind` exist directly on both x86-64 and ARM64.
The multiplexed `socketcall` is a 32-bit-x86 artifact, and Leash denies it as a foreign-ABI syscall (section 5).
`socket` itself is pass-through, and the boundary is enforced and traced at `connect`, `bind`, and destination-bearing `sendto`.

A filter subtlety splits `sendto` from `sendmsg`.
The BPF filter sees only register arguments.
It can trap `sendto` selectively, because its destination pointer is a register that the filter can test for null, so only sends on an unconnected socket trap.
The destination of `sendmsg` lives in `msghdr.msg_name`, behind the message pointer that the filter cannot dereference.
The filter cannot condition on it, so either every `sendmsg` traps (a hot-path cost on connected-socket data traffic) or none does.
v1 mediates the connection boundary at `connect`/`bind`/`sendto`.
It treats `sendmsg` to an unconnected socket as a named residual in [`escapes.md`](escapes.md) rather than trapping all `sendmsg`.
Revisiting this is a tier:2 change if a workload sends to unconnected sockets via `sendmsg`.

Landlock's network rules are port-based, so they cannot enforce a host allowlist (FR-7), and the supported ABI range exposes only TCP port rights.
Host-level enforcement and UDP destination enforcement therefore rest on the seccomp decision.
A bare `CONTINUE` would let a second thread rewrite the address or payload between the supervisor's read and the kernel's use.
ADR-0020 closes that race by duplicating the actual child socket and making the confined broker execute against once-copied inputs.
Leash uses `CONTINUE` only where the policy imposes no host constraint and no pointer value affects the allow.

## 4. The allow-realization rule (normative)

ADR-0020 refines rules 2 and 3 with a Landlock-confined broker.
The unrestricted supervisor never performs a policy-governed side effect.
Filesystem opens and mutations use a broker prepare phase with retained handles, followed by record, final `ID_VALID`, and broker commit.
Network operations use a `pidfd_getfd` duplicate of the actual child socket and execute in the broker without replacing the child fd.
An operation that exceeds the broker deadline aborts the run fail-closed.
A prepare phase that fails before policy evaluation is a fail-closed `deny` under `failsafe:realization`, and the child receives the broker's errno.
The event records that errno ([`trace.md`](trace.md) section 2), so the report can separate a missing path (`ENOENT`, `ENOTDIR`) from a refused resolution (`ELOOP`, `EXDEV`).
The decision itself does not change.

One rule governs every "allow" response, and it is the load-bearing security decision of this file (I4).
[`notify-loop.md`](notify-loop.md) restates it in short form, and the two must agree.
The rule binds decisions that constrain, which in practice means enforce-mode allows.
In record-only mode, every decision is allow and there is no anchor set to resolve beneath.
Leash realizes those allows with `CONTINUE`, and [`escapes.md`](escapes.md) section 4 names the trace-fidelity residual (ADR-0017).
The denied-and-recorded set (section 5) and the case-C deny are unaffected, and they deny in both modes.
ADR-0019 pinned one exception on 2026-07-23 (the issue #26 hygiene pass).
A malformed or over-cap network address records a `raw` allow in record-only mode and a `raw` fail-closed deny in enforce mode ([`notify-loop.md`](notify-loop.md) sections 2 and 4, [`trace.md`](trace.md) section 2).

1. If the decision reads only the syscall number or scalar and flag register arguments, Leash realizes the allow with `SECCOMP_USER_NOTIF_FLAG_CONTINUE`.
   The kernel re-executes the same syscall, and there is no child-controlled memory to race.
2. If the decision reads a pointer argument (a path, a `sockaddr`) and the syscall returns an fd, Leash realizes the allow with `SECCOMP_ADDFD`.
   The confined broker opens the resolved resource and returns the fd for supervisor injection.
   The child never gets a re-editable argument between check and use.
3. If the decision reads a pointer argument and no fd can be injected as the return value, the confined broker performs the operation on a pinned resource, and the supervisor spoofs the exact return value or errno.
   `CONTINUE` is not used, because it would re-read child memory.
   Filesystem mutations use retained broker handles.
   Network calls use a `pidfd_getfd` duplicate of the actual child socket, so no argument fd is replaced.
4. `execve` and `execveat` are the one exception where an allow must use `CONTINUE`.
   Enforcement is delegated to the Landlock `FS_EXECUTE` backstop (section 3.3), and the residual is recorded.

The confined broker does path resolution for cases 2 and 3 with `openat2` against an inherited authoritative root dirfd.
`RESOLVE_BENEATH` rejects absolute paths, so the anchor is always explicit.
The flag set, fixed at slate 2, differs by anchor.

- Resolution beneath the workspace uses `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS`.
  In-tree symlinks are followed, because real projects depend on them (pnpm's `node_modules`, virtualenvs).
  The kernel still guarantees that the final target stays beneath the workspace anchor, rejecting absolute symlinks and any `..` escape.
  Magic links are refused explicitly.
- Resolution against any other allowed root uses `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` (which implies `NO_MAGICLINKS`).
  Out-of-workspace allows are rare, explicit paths and get the strictest treatment.
- The namespace-root (`/`) anchor is the one non-workspace exception (ADR-0023).
  It uses `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`.
  `RESOLVE_BENEATH` rejects every absolute symlink, so it would refuse `/usr/share/locale/locale.alias -> /etc/locale.alias` and `/etc/localtime` for a path that the policy allows.
  With the root dirfd being the real `/`, `RESOLVE_IN_ROOT` gives ordinary path semantics (absolute symlinks restart at `/`, and `..` at `/` stays at `/`), while magic links stay refused.

Leash always evaluates policy against the final resolved path.
This is what defeats the symlink and `/proc` self-reference escapes (SR-2).
The identity the policy sees is still read back from the opened handle, so Leash denies a symlink into a denied path.

For a child `openat2`, v1 accepts the base `open_how` layout plus zero-filled extension bytes.
Nonzero extension bytes return `E2BIG`.
`O_PATH` with any flag outside `O_DIRECTORY`, `O_NOFOLLOW`, and `O_CLOEXEC` (an access mode, `O_CREAT`, `O_TRUNC`) returns `EINVAL`, as the kernel's `openat2` does, and Leash opens or creates nothing.
When several apply, `E2BIG` takes precedence, then `EINVAL`, then `EOPNOTSUPP`.

The caller's `resolve` flags `RESOLVE_NO_XDEV`, `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_SYMLINKS`, and `RESOLVE_BENEATH` only narrow how the caller's own spelling of the path can resolve.
They add no authority and do not change the object the policy judged.
The supervisor honors them because modern `tar` opens each directory it extracts into with `RESOLVE_BENEATH`.
After the policy allows the open, the supervisor resolves the spelling once more without opening anything.
It resolves from the directory the spelling starts from and with the caller's bits, and it answers the `EXDEV` or `ELOOP` that the kernel would give.
That directory is the real object the agent holds, opened as an `O_PATH` descriptor through `/proc/<pid>/cwd` or `/proc/<pid>/fd/<n>`, and never the directory its link reads back as text.
Opening that magic link is safe here.
It names the agent's own working directory or descriptor, the kernel jumps to the object without walking any path text, and the result is only a base to resolve from.
The supervisor checks that the notification is still valid after that open and before it uses the result, and it drops the call if it is not.

An absolute spelling resolves from the supervisor's own root, as the kernel resolves it for every caller.
With `O_CREAT|O_EXCL`, the check does not follow a final symlink, as the kernel does not, so Leash leaves an existing one to the real open, which answers `EEXIST`.
Leash records a refusal as a second event under `failsafe:realization` with the errno, like any other failure after a recorded allow.
Any other outcome of that check is left to the real open, which answers it.
A spelling that cannot be checked, because its directory cannot be opened, returns `EOPNOTSUPP`.
The check and the open are separate resolutions of the spelling, so the caller's guarantee is best-effort under a concurrent swap of a path component.
The object the policy judged is still the one that is opened.
The check runs in the supervisor, outside the broker's deadline, so a hung mount on the path can stall the loop, tracked in issue #62.

`RESOLVE_IN_ROOT` and `RESOLVE_CACHED` return `EOPNOTSUPP`.
The first changes what the spelling means, and the second changes whether the call can block, and the same second resolution checks neither.
A bit outside the six the kernel defines, and `RESOLVE_BENEATH` with `RESOLVE_IN_ROOT`, return `EINVAL`, as the kernel does.

## 5. The denied-and-recorded set

The filter routes these to the supervisor as `SECCOMP_RET_USER_NOTIF`, and Leash always denies them, but it records them first.
They can establish I/O that the mediation surface cannot see, and an operator, especially in record-only mode, wants to see that the agent reached for them (SR-4, SR-3, NFR-3):

- `io_uring_setup` (and therefore `io_uring_enter` and `io_uring_register`, which are useless without it).
  `io_uring` submits reads, writes, opens, and connects out of band through a shared ring that the seccomp filter does not observe, so it is a first-class bypass.
  Leash denies it in both modes.
  In enforce mode, it is an unmediated I/O path that the policy could not constrain (SR-4).
  In record-only mode, allowing it would make the trace silently incomplete, because the ring's I/O would never appear as an event.
  Denying it is not policy enforcement, because no rule is involved.
  It refuses to let the agent make the trace lie, so it does not contradict "record-only enforces nothing".
  The trap rather than `RET_ERRNO` makes the denied `io_uring_setup` itself an event that the operator sees.
  The cost is that an agent that genuinely needs `io_uring` fails in record-only mode rather than running with a partial trace.
  This is the accepted trade (slate 2).
  Relaxing SR-4 for a path requires a spec change that adds equivalent mediation and its escape tests first.
- `pidfd_getfd`, placed here by ADR-0019 on 2026-07-23.
  It imports a file descriptor out of another process (section 3.4), so no mediated syscall decided the resource that fd names.
  Every later read or write on it is I/O that the trace cannot attribute.
  That is the same silent incompleteness that the `io_uring_setup` denial prevents.
  This is why Leash denies it in both modes and does not scope it by mode.
  Refusing it is not policy enforcement, but a refusal to let the agent make the trace lie.
  The recorded id is `sr4:pidfd_getfd`, in both modes.
- Legacy AIO (`io_setup`, `io_submit`), in a snapshot run only (ADR-0024 rule 8).
  The freezer stops tasks, not in-flight I/O, so an AIO write can land across a capture boundary.
  Outside a snapshot run, AIO is allowed, unmediated and unrecorded (measurement 0003 question 4).
  Leash records the denial as an event and scopes it to snapshot runs.
- Foreign-ABI entry.
  The filter pins the architecture (`AUDIT_ARCH_X86_64` or `AUDIT_ARCH_AARCH64`) and routes any mismatch to deny-and-record.
  Pinning the arch alone does not close the x32 ABI.
  x32 syscalls arrive with `arch == AUDIT_ARCH_X86_64` but with `__X32_SYSCALL_BIT` (bit 30) set in the syscall number.
  The filter must therefore also deny any `nr` with that bit set, or it would read an x32 number against the x86-64 table (the real arch-confusion bypass).
  The 32-bit `int 0x80` path does report `AUDIT_ARCH_I386` and is caught by the arch pin.
  `socketcall` and the other 32-bit multiplexers fall out of the same rule.
  (FR-15, SR-3.)

Denied means that the syscall's effect never happens, and the child receives an errno after Leash records the event.
This is consistent with fail-closed (I3): the boundary holds by the action not taking effect.
If the supervisor is down, the closed notify fd fails these closed anyway (`ENOSYS`).

## 6. Pass-through, and its residual

Everything not named above is pass-through.
That covers the compute and memory syscalls (`mmap` of an authorized fd, `mprotect`, `brk`, `futex`, `nanosleep`, `getpid`, the `read`/`write` family per section 2), and fd operations on already-decided descriptors (`dup3`, `fcntl`, `close`).
None crosses the boundary to a resource that was not already decided.

The residual of default-allow is that a policy-relevant syscall absent from the mediated set passes unmediated.
Three things bound it:

- The Landlock backstop independently catches filesystem and network effects, and it does not depend on the enumeration being complete (ADR-0003).
- Process creation cannot escape mediation, because inheritance is automatic (I1, section 1).
- Review treats the enumeration as a tier:2 surface, with `strace`-based coverage tests over a real agent workload that surface any policy-relevant syscall reaching the kernel unenumerated ([`escapes.md`](escapes.md), NFR-5).

Landlock cannot backstop host-level network egress.
It is the one place where the enumeration must be complete on its own (ADR-0013), which is why Leash draws the network family most conservatively.
