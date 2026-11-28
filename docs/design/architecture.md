# Architecture

- Status: settled (design layer frozen 2026-07-08)
- Governs: how the supervisor is structured and how it brings a run into being.
- Cites: FR-1, FR-3, FR-8, FR-9, FR-14, FR-15, SR-1, SR-3, ADR-0002, ADR-0003, ADR-0006, ADR-0007, ADR-0011, ADR-0019, ADR-0021.

This is the entry point to the design.
It fixes the process and trust model, the invariants every other design file cites, the module decomposition, and the supervisor lifecycle from preflight to shutdown.
[`../CONTEXT.md`](../CONTEXT.md) defines the terms, and this layer uses them exactly.

## 1. System overview

Leash is one supervisor process that mediates one child process tree at the operating-system boundary (ADR-0006).
The child starts under a seccomp filter that returns `SECCOMP_RET_USER_NOTIF` for every mediated syscall.
The child blocks, and the supervisor holds the notification fd.
The supervisor decides allow, deny, or ask, records an event, and only then lets the kernel proceed.

In enforce mode, Landlock adds a second boundary that the kernel enforces.
The child applies it before it execs the agent.
It is a filesystem boundary always, and a network-port boundary where the running ABI supports it (ADR-0003, ADR-0013).
It holds even where the decision logic has a gap.
Record-only mode applies no general policy enforcement (ADR-0010).

Snapshots exist only in enforce mode, and only when the operator passes `--snapshots` (ADR-0024).
The ADR-0022 capture barrier applies to them.

```
  leash (supervisor, trusted)              child (agent + whole process tree, untrusted)
  +-----------------------------+          +--------------------------------+
  | cli          policy engine  |  notify  |  agent / node / bash / curl    |
  | supervisor   recorder       |<-- fd ---|  every mediated syscall traps   |
  | sandbox      snapshot mgr   |          |  via the seccomp filter         |
  |              approval UI     |          |  Landlock ruleset applied       |
  +-----------------------------+          |  by the child before exec       |
        |                                  +--------------------------------+
        | authors                                    |
        v                                            v
   trace + snapshots (state dir)                   workspace
```

The trace and snapshots live under a per-run directory in the state directory.
That directory is outside the workspace and, in enforce mode, denied to the child (FR-21, FR-3).
[`snapshot.md`](snapshot.md) describes snapshot storage.

## 2. Trust model

The operator is trusted.
The child is the agent and every process it spawns, and it is hostile by assumption (SR-1).
It can act through prompt injection, a compromised dependency, or plain error, and it runs with the operator's privileges.
The boundary is the trust line between the two.
No child action crosses it without mediation.

Out of scope, and not defended against:

- kernel exploits and privilege escalation past the OS boundary
- hardware and micro-architectural side channels
- a malicious operator
- covert exfiltration through channels the policy allows (spec section 9)

[`escapes.md`](escapes.md) lists the escape classes in scope and the mechanism that stops each.

## 3. Invariants

Every design choice in this layer preserves these properties.
Other design files cite them by ID.

- I1: No policy-relevant syscall of the supervised child tree reaches the kernel without mediation.
  New processes created by `fork`, `clone`, `clone3`, and `execve` inherit the seccomp filter, so a grandchild is mediated exactly as the agent is.
  Any change to process handling re-verifies this.
  (FR-1, FR-4, SR-2.)
- I2: The supervisor is the sole author of the trace and the sole owner of the decision path.
  In enforce mode the child is denied the state directory (FR-3, FR-21), so the policy boundary protects the trace.
  The two layers do different jobs (ADR-0024 decision 3).
  Before any policy rule, the seccomp layer applies an implicit, first-ranked deny.
  It covers every access to the resolved state root and to anything beneath it, reads included.
  Its matched id is `implicit:state_root`.
  The same rule denies removing, replacing, or altering (chmod, chown, truncate) an ancestor of the root.
  It also denies each symlink that the operator's `--state-dir` spelling traversed, and exec of a file beneath the root.
  An enforce run cannot be built without the resolved root, which is resolved once before any process exists.
  A sibling rule, `implicit:supervisor_proc`, denies every path under `/proc/<pid>/` of the supervisor and of its broker.
  The broker closes every descriptor it does not need, so it holds no handle on the trace.
  Landlock backs up the state-root deny only where no policy grant overlaps the root, because its grants never subtract.
  Where no grant overlaps, Landlock denies reads as well as writes.
  Where one does, only the seccomp layer holds.
  A snapshot run refuses before spawn when a write-class grant overlaps the state root (ADR-0024).
  In record-only mode, trace integrity rests on filesystem permissions and does not resist hostile same-uid tampering.
  Snapshots exist only in enforce mode (ADR-0024), and the run protects their retained state.
  At rest, the operator can check that state only against a chain head kept outside the store (`--expect`).
  It is not protected against other same-uid processes outside the run's tree, during or between runs.
  The ADR-0022 custodian is the deferred path to that protection.
  [`escapes.md`](escapes.md) names the distinction and the residual.
- I3: Every decision fails closed.
  Any supervisor error, crash, or decision timeout resolves the pending action to deny.
  The child never gets a default allow.
  One arc is scoped by mode, the same way I2 is.
  Where the supervisor cannot decode a network address from the trapped `sockaddr`, enforce mode denies.
  Record-only mode records the attempt with no destination and continues.
  It applies no general network policy enforcement (ADR-0010, ADR-0019, and FR-9 as it scopes this arc).
  That arc is the only one scoped by mode.
  Every other arc denies in both modes:
  - an undecodable filesystem or process-creation fact
  - a recorder-write failure
  - a crash
  - a decision timeout
  - the denied-and-recorded set (SR-4), whose members are `io_uring_setup` and `pidfd_getfd`

  The `pidfd_getfd` call imports an fd that the trace cannot otherwise attribute, so it denies in record-only mode too.
  [`escapes.md`](escapes.md) names the residuals.
  (FR-9, NFR-1.)
- I4: Decisions use kernel-trusted data, never child-controlled memory read naively.
  The supervisor resolves pointer arguments itself and does not trust them as the child presented them.
  (SR-2. [`notify-loop.md`](notify-loop.md) covers TOCTOU handling.)
- I5: No control is described as enforced without a passing escape-attempt test.
  (NFR-5.)

## 4. Module decomposition

Leash has six modules.
The security-critical, hard-to-test machinery (the notify loop and the sandbox setup) stays thin and delegates every decision to pure, exhaustively testable code (NFR-6, ADR-0004).

| Module | Responsibility | Depends on |
|---|---|---|
| `policy` | Parse and validate the policy, and evaluate a decision from a typed fact. Pure: facts in, decision plus matched-rule id out, no IO. | nothing outside its own types |
| `supervisor` | Own the notify fd, run the decision loop, and orchestrate preflight, spawn, run, and shutdown. | `policy`, `recorder`, `snapshot`, `sandbox` |
| `recorder` | Single writer of the trace and the session report. | its own event types |
| `snapshot` | Capture the workspace into the store (copy backend, with overlay gated by ADR-0009 and ADR-0022), and implement rewind and diff. | none on the hot path |
| `sandbox` | Build the seccomp filter, compile and apply the Landlock ruleset, and own the child-side spawn steps. | `policy` (to derive the Landlock subset) |
| `cli` | Parse arguments, select and stamp the mode, and dispatch `run`, `rewind`, `diff`, and run management. | `supervisor`, `snapshot`, `recorder` |

The load-bearing seam is between `supervisor` and `policy`.
The supervisor gathers facts from the kernel and the notification and hands the `policy` engine a typed fact.
It gets back a decision and the id of the matched rule, which the recorder stamps into the event.
The engine performs no IO and reads no child memory, so tests run it without a live child (ADR-0004).
The supervisor enforces the decision (deny, allow, ask, or fd injection), not the engine.

## 5. Supervisor lifecycle

### 5.1 Preflight

Before any child exists, the supervisor confirms that the host can support the boundary it is about to claim.
It refuses to run rather than degrade silently (FR-14).
Preflight bundles four probes.

- Kernel floor: Leash requires Linux 5.19 or later.
  Preflight verifies the capabilities, not just the version string (FR-14, ADR-0012).
  The capabilities are `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`, `SECCOMP_ADDFD` with `ADDFD_FLAG_SEND`, and Landlock ABI 2.
  Below the floor, Leash refuses with a clear message.
  A `ptrace`-based fallback below the floor was rejected.
  It has high overhead, races on `fork` and `clone`, and handles multi-threaded children badly, so degrading to it would weaken the boundary Leash claims.
- Landlock ABI: The supervisor queries the supported ABI at runtime and masks the handled access rights to it.
  An unmasked right on an older ABI fails ruleset creation with `EINVAL`.
  Rights arrived over versions:
  - filesystem access from ABI 1
  - cross-directory rename and link (`FS_REFER`) from ABI 2 (Linux 5.19, the floor)
  - file truncation (`FS_TRUNCATE`) from ABI 3 (Linux 6.2)
  - TCP connect and bind (`NET_*`) from ABI 4 (Linux 6.7)

  The floor guarantees ABI 2, and preflight probes anything above it.
  The degrade table below fixes what happens when a backstop the policy can use is above the running ABI.
- Snapshot prerequisites: A `--snapshots` run (enforce mode only, ADR-0024) requires these:
  - a usable delegated cgroup v2
  - verified freezer completion
  - whole-tree termination
  - Landlock ABI 3 or higher
  - protection against child migration and control-plane writes

  The run-time protection is the implicit state-root and cgroup denies, plus refusal of overlapping write-class Landlock grants.
  Missing support refuses before spawn, and unfrozen copy is not a fallback.
  The supervisor implements all of this, and `leash run --snapshots` turns it on.
  The ADR-0022 custodian (a separately provisioned, distinct-host-UID snapshot custodian) is deferred hardening, not a prerequisite.
  It would protect canonical state across runs, and its implementation and adversarial validation remain pending.
- Snapshot backend: Copy is the initial backend under ADR-0022.
  Overlay is not implemented (ADR-0009, ADR-0022).
  Overlay support alone does not enable overlay.
  Its complete mount, capture, retained-baseline, and offline restore lifecycle must pass equivalence tests first.
  The selected backend and the reason go into run metadata.
  Both backends require the same capture barrier.

The table below shows which backstop the enforce-mode Landlock ruleset can carry at a given ABI.
Record-only mode applies no general policy Landlock ruleset (ADR-0010).
Per ADR-0013, the seccomp layer is the primary decision layer.
A missing backstop therefore degrades to seccomp-only with a named residual, and the run still starts.

| Backstop | Needs | Record-only | Enforce |
|---|---|---|---|
| General policy Landlock ruleset | - | not applied | applied |
| Filesystem access + cross-dir rename/link | ABI 2 (floor guarantees) | not applied | applied |
| Truncation | ABI 3 (Linux 6.2) | not applied | applied where present. Below, seccomp mediates `truncate` and the missing backstop is stamped as a residual |
| Network port | ABI 4 (Linux 6.7) | not applied | applied where present. Below, seccomp enforces the port and the missing backstop is stamped |
| Network host | kernel cannot express it at any ABI | not applied | always seccomp-only, residual named (ADR-0013) |

In enforce mode, no policy-required boundary is left to hold silently (I3, SR-3).
Where the kernel can back a dimension, Leash uses the backstop.
Where it cannot at the running ABI, the seccomp layer enforces the dimension and Leash stamps the gap into the trace (ADR-0013).
The only hard refusal is below the kernel floor.
In both modes, the seccomp layer mediates the relevant syscalls for the trace, whatever Landlock does.

### 5.2 Spawn protocol

The kernel API and the invariants force this order.

1. The supervisor prepares the per-run directory and the selected snapshot backend.
   A snapshot run (enforce mode with `--snapshots`) must establish the ADR-0024 prerequisites and the initial capture before spawn (FR-21).
   The run cgroup must contain the child before untrusted execution.
   Descendants inherit membership, and the supervisor stays outside.
2. The supervisor creates a socketpair for the notify-fd handoff, then forks the child.
3. The child installs the seccomp filter with `SECCOMP_FILTER_FLAG_NEW_LISTENER` and `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`.
   The second flag prevents a non-fatal signal from cancelling a received notification before `SEND` (ADR-0012).
   On kernels without upstream fix `cce436aafc2a`, the accepted post-`SEND` reply-loss race can still restart and double-execute a supervisor-performed action (ADR-0021).
   Filter installation returns the notification fd, and the child sets `no_new_privs`.
   The filter survives `execve` regardless.
   The `no_new_privs` bit lets an unprivileged supervisor install the filter, and it makes the filter bind across a setuid `execve`, so the agent cannot shed it.
4. The child sends the notification fd to the supervisor over the socketpair with `SCM_RIGHTS`.
   It then waits for the supervisor to acknowledge that it holds the fd and is ready to serve.
5. In enforce mode, the child applies the Landlock ruleset.
   The ruleset grants exactly the workspace, the explicitly allowed paths, and the TCP port backstop for allowed hosts (ADR-0003, ADR-0013).
   In record-only mode, the child skips the general policy ruleset (ADR-0010).
   The child applies Landlock before exec, because a process can only restrict itself and its descendants.
   The child then sends a second handshake byte.
   The parent does not return from spawn until that byte confirms that every pre-exec boundary is installed.
6. The child closes every file descriptor not on its allowlist, to close fd-inheritance escapes (see [`escapes.md`](escapes.md)).
   It then calls `execve` on the agent command.
   The filter is already installed, so the `execve` of the agent is itself the first mediated event (FR-1, FR-4).

Any failure before step 6 aborts the run before the agent executes.
The supervisor tears down the run directory and exits non-zero (I3, FR-9).
A run that cannot establish the full boundary does not start.

### 5.3 Run

The supervisor serves the notify fd on a single decision thread (ADR-0011).
It receives one notification, validates it, gathers facts, evaluates the policy, records the event, responds, and repeats.
[`notify-loop.md`](notify-loop.md) gives the protocol, the fact-gathering rules, and the complete fail-closed enumeration.
Filesystem-write events feed step detection and snapshot capture ([`snapshot.md`](snapshot.md)).
Event silence is only a scheduling heuristic.
The ADR-0022 boundary stops broker mutation dispatch and completes outstanding broker work.
It then waits for a verified whole-cgroup freeze and asynchronous-I/O quiescence, and it captures and publishes before it thaws.
These requirements apply to both backends.

### 5.4 Shutdown

A successful final capture requires the entire run cgroup to be empty of descendants as well as the initial child (ADR-0022).
On abort, Leash terminates the whole cgroup and denies pending decisions.
It never reports an incomplete capture as a successful final boundary.
After a successful final capture, Leash writes the run-end event, finalizes the trace, and emits the human-readable session report (FR-5).
The report names the active mode (FR-19).
The captured snapshots persist under the run directory (FR-21).

## 6. Concurrency model

The decision loop is single-threaded: it fully handles one notification before it receives the next (ADR-0011).
Trace order is decision order, the recorder needs no synchronization (ADR-0002), and the fail-closed enumeration stays finite and checkable (NFR-6).
The accepted cost is that a pending ask stalls other mediated syscalls in the child tree.
An ask already pauses the child by design, so a stalled sibling only sees a slow syscall.
If M1 measurements show that the loop is the overhead bottleneck (NFR-2, OQ-5), the fix is to supersede ADR-0011, not to thread the loop quietly.
