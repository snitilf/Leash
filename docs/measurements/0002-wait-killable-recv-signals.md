# Measurement 0002: WAIT_KILLABLE_RECV signal semantics (issue #36)

- Status: measured 2026-07-26 on the codespace Linux host.
  The same suite runs on the merge branch in CI (kernel 6.17.0-1022-azure) as confirmation.
- Governs: the resolution of issue #36 and the correctness of the claims in `design/notify-loop.md` section 4.1 and ADR-0012 about signal cancellation of received notifications.
- Cites: ADR-0012, ADR-0020, ADR-0021, SPEC.md FR-3, FR-9, I3, I4, `design/notify-loop.md` section 4.1.
- Method recorded before any number, per the project's evidence discipline.

This document records what a caught, non-fatal signal does to a seccomp user notification that the supervisor has already received.
The result is measured, not read out of kernel source.
The trigger was CI run 31973092653 (kernel 6.17.0-1022-azure).
A caught SIGALRM cancelled a received ask notification, the trapped syscall returned EINTR and re-trapped, and the operator saw a second prompt for one held open.
That contradicted `notify-loop.md` section 4.1 as written.

## 1. What is measured

One kernel behavior, in five cases (`tests/wait_killable_recv_linux.rs`):

1. Post-RECV, no SA_RESTART: `RECV` a notification, `tgkill` the trapped thread with a caught SIGUSR1, then check `ID_VALID`, `SEND`, and the child's syscall result.
2. Pre-RECV control: signal the trapped thread after the notification is queued but before `RECV`.
   The documented pre-5.19-style behavior (EINTR, handler runs, notification dies) must still hold here.
3. Post-RECV, SA_RESTART: the same as case 1, with the handler installed with `SA_RESTART`.
4. Post-RECV signal storm: five queued SIGRTMIN deliveries to the trapped thread, 50 ms apart, while one notification is pending.
5. CI replica: the exact anomaly shape from run 31973092653.
   A single-threaded python child arms `setitimer(ITIMER_REAL, 1.0)` and opens a file while the supervisor holds the notification for 1.5 s.

The probe uses the production filter-install path (`spawn_supervised`, which passes `NEW_LISTENER | WAIT_KILLABLE_RECV`).
It signals the trapped thread by tid, taken from the `pid` field of the notification.
A process-directed signal therefore cannot land on an unrelated thread and prove nothing.

## 2. Finding: the flag bit was wrong

Before any kernel-semantics question had an answer, the probe showed cancellation on every kernel tried, including where the source said it was impossible.
The cause was in our own constant.
`src/supervisor/notify.rs` defined `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` as `1 << 4`, but uapi `include/uapi/linux/seccomp.h` defines it as `1 << 5`.
Bit 4 is `SECCOMP_FILTER_FLAG_TSYNC_ESRCH`.
The kernel accepted the mask (bit 4 is a valid flag), installation succeeded, and the preflight probe passed, because preflight validates flag-mask acceptance, not semantics.
The filter never had `wait_killable_recv` set.
Every notification wait was therefore interruptible, and every caught signal cancelled a received notification, on every kernel, exactly matching the CI anomaly.
With the constant corrected to `1 << 5`, the documented semantics appear.

Lesson recorded for `design/notify-loop.md` section 4.1: a behavioral test must pin a claimed kernel guarantee, not the success of the install that was supposed to enable it.

## 3. Results with the corrected flag

Kernel: Linux 6.8.0-1052-azure x86_64 (GitHub codespace, `.devcontainer/devcontainer.json`).
Suite: `cargo test --test wait_killable_recv_linux`, 6 of 6 pass.

| Case | Expected per `notify-loop.md` 4.1 | Observed |
|------|-----------------------------------|----------|
| 1. post-RECV signal | notification survives, `SEND` succeeds, and the handler runs only after the syscall completes | `ID_VALID` true after the signal, `SEND` ok, child output `HANDLER_RAN` then `RESULT:errno-13` (the `EACCES` we sent), and no second trap |
| 2. pre-RECV control | notification cancelled, syscall returns EINTR, and the handler runs | `ID_VALID` false, `SEND` fails `ENOENT`, and child output `HANDLER_RAN` then `RESULT:errno-4` |
| 3. post-RECV with SA_RESTART | as case 1 | as case 1 |
| 4. signal storm (5x) | as case 1 | as case 1, with one notification, one `SEND`, and no re-trap |
| 5. CI replica (python + setitimer) | no handler and no second trap while pending | `handler-ran-while-pending=false`, `second-trap-before-send=false`, no PEP 475 retry |

Ask-level end-to-end confirmation: the `tests/ask_linux.rs` case `a_caught_signal_during_the_ask_does_not_disturb_the_held_syscall` restores the scenario that failed in CI (caught SIGALRM during a pending ask).
It pins one prompt, one recorded open, and one completion.

## 4. Residual risk, recorded not claimed away

Upstream fix `cce436aafc2a` covers a narrower race.
Its title is "seccomp: Fix a race with WAIT_KILLABLE_RECV if the tracer replies too fast", merged 2025-07-25, first released after 6.17, bugzilla 220291 reported by the Syd sandbox.
A signal wakes the tracee from its interruptible wait, and the supervisor's `SEND` lands before the tracee re-acquires the notification lock.
The old re-check (`state == SENT`) then misses the already-`REPLIED` notification, and the tracee discards the reply and restarts the syscall.
The window is the microseconds between the wake and the lock.
The consequence is the double-execution case that `notify-loop.md` section 4.1 exists to prevent, so on kernels without the fix a supervisor-performed side effect can still run twice, rarely.
Neither measured kernel (6.8.0-1052-azure codespace, 6.17.0-1022-azure CI) carries the fix.
Leash cannot close that race from userspace.
The kernel floor stays 5.19 (ADR-0012 unchanged), and `notify-loop.md` section 4.1 names this residual risk.

## 5. Reproduction

```sh
cargo test --test wait_killable_recv_linux -- --test-threads=1 --nocapture
cargo test --test ask_linux a_caught_signal
```

Both require Linux with seccomp user notification.
On the dev host they run in the project codespace (`.devcontainer/devcontainer.json`), and in CI on every pull request.
