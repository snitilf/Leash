# Leash - Context (Ubiquitous Language)

This file is the canonical vocabulary of the Leash project.
Every document, identifier, commit message, and test name uses these terms exactly.
When several words exist for one concept, the canonical term is defined and the rejected synonyms are listed under `_Avoid_`.

This file is a glossary, not a spec.
It defines what terms are.
The spec and design say how things work, and ADRs say why choices were made.

## Core

### Agent

The AI coding tool that Leash supervises (e.g. Claude Code, Cursor's agent), treated as untrusted.
It includes every process the tool spawns.

_Avoid_: AI, model, assistant, tool (when you mean the supervised program)

### Supervisor

The trusted `leash` process that mediates the agent.
It holds the policy, the recorder, and the snapshot manager.
It is the sole author of the audit log.

_Avoid_: monitor, parent, host

### Child

The supervised process tree rooted at the agent.
Everything in it is inside the security boundary and untrusted.

_Avoid_: target, sandbox (the child is inside the sandbox, it is not the sandbox)

### Workspace

The directory tree that the agent can read and write by default, normally the project repository it works on.

_Avoid_: project dir, sandbox dir, working directory (ambiguous with process cwd)

## Mediation

### Mediated syscall

A system call that the supervisor intercepts and decides on before the kernel executes it.
The set of mediated syscalls is explicit and reviewed.

_Avoid_: hooked call, trapped call (use "mediated")

### Decision

The supervisor's verdict on a mediated syscall: allow, deny, or ask.
A decision always resolves.
On error it resolves to deny (fail-closed), with the one mode-scoped exception that FR-9 states.

_Avoid_: verdict, ruling, judgement

### Policy

The declarative, user-authored rules (data, not code) that determine decisions.
They are expressed over paths, hosts, and binaries.

_Avoid_: config, ruleset (reserve "ruleset" for the Landlock kernel object)

### Ask (an approval)

A decision that pauses the child and requests a human yes or no before proceeding.

_Avoid_: prompt (collides with LLM "prompt"), confirm

### Record-only (mode)

The run mode in which every mediated syscall is allowed and traced, except the unmediated-I/O-path syscalls that SR-4 denies in both modes.
Nothing else is enforced (FR-19).
A run gets this mode when no policy file exists.

_Avoid_: monitor mode, audit mode, dry-run

### Enforce (mode)

The run mode in which decisions are enforced deny-by-default per the policy (FR-19).
It requires a policy file.

_Avoid_: strict mode, secure mode, sandbox mode

## Recording and time travel

### Event

One recorded fact about something the child did: a mediated syscall and its decision.
It is the unit of the audit log.

_Avoid_: log line, record (reserve "record" for ADRs)

### Trace

The ordered, append-only sequence of events for one supervised run.
It is the ground-truth account of what the agent did.

_Avoid_: log, history, transcript (a transcript is the agent's self-report, and a trace is ground truth, which is the whole point of the project)

### Run

One complete supervised session, one invocation of `leash run`.
It produces one trace.

_Avoid_: session, execution

### Session report

The human-readable summary produced at the end of a run (FR-5).
It lists the files touched, processes spawned, and network connections attempted, each with its decision, plus the active mode.
It is a fixed compound term carried from the spec, and it is the one sanctioned use of the word "session", which is otherwise avoided in favor of "run".

_Avoid_: run report, summary (the canonical compound is "session report")

### Snapshot

The supported filesystem state of the workspace, captured at a step boundary, which enables rewind and diff.
Exactness requires exclusive workspace ownership and a completed capture barrier (ADR-0022).
Snapshots exist only in enforce runs that pass `--snapshots` (ADR-0024).
A snapshot does not include process state or application transactions.

_Avoid_: checkpoint, backup

### Step

One coalesced burst of the child's mediated filesystem writes.
Event quiescence proposes a boundary, and its snapshot requires a completed capture barrier (FR-17, ADR-0022).
Writes through existing descriptors or mappings do not need to produce their own steps.
Rewind targets only steps with a committed step event (ADR-0024).

_Avoid_: tick, frame

### Rewind

Restoring the supported workspace filesystem state to an earlier snapshot, offline under exclusive ownership, after the run's cgroup is gone (ADR-0022, ADR-0024).
Rewind treats the store as untrusted input and writes nothing outside the workspace.
It reverses effects on the filesystem and does not re-run the agent.

_Avoid_: replay (forbidden, because it implies deterministic re-execution of the model, which Leash never does), rollback, undo (informal only)

### Diff (of runs)

A comparison of the effects of two runs, computed from their snapshots and traces.

_Avoid_: compare, delta

## Security

### Boundary

The trust line between the supervisor (trusted) and the child (untrusted).
No child action crosses it unmediated.

_Avoid_: barrier, wall (informal only)

### Escape

An action by the child that achieves a policy-forbidden effect despite the boundary.
Every claimed control must have tests that prove named escapes fail.

_Avoid_: bypass (acceptable informally, but "escape" is canonical), breakout

### Fail-closed

The property that any supervisor error, crash, or timeout resolves a pending decision to deny, never allow.
FR-9 states the rule and the one arc it scopes by mode.

_Avoid_: fail-safe, fail-secure
