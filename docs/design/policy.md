# Policy

- Status: settled (slate 2 closed 2026-07-08)
- Governs: the policy file format, the predicate vocabulary, how a decision is evaluated from it, how it is rejected, and how the Landlock ruleset is derived from it.
- Cites: FR-6, FR-7, FR-18, FR-19, NFR-3, NFR-6, SR-3, ADR-0003, ADR-0004, ADR-0010, ADR-0013.
  [`architecture.md`](architecture.md) defines invariants I3 and I4.

The policy is declarative data (ADR-0004).
The operator reads, diffs, and reviews one file, and a pure engine evaluates it (NFR-6).
This file fixes the schema and the evaluation model.
The engine consumes the typed fact that the notify loop builds ([`notify-loop.md`](notify-loop.md)).
It returns a decision plus the matched-rule id, which the recorder stamps into the event ([`trace.md`](trace.md)).
[`../CONTEXT.md`](../CONTEXT.md) defines the terms.

## 1. File shape

A policy is a TOML file with an explicit schema-version field and three rule tables, one per predicate family (FR-7, FR-18).
Order within a table is significant (section 3).

```toml
schema_version = 1

# filesystem rules, evaluated top to bottom
[[fs]]
path   = "~/.ssh/**"
mode   = ["read", "write"]
action = "deny"

[[fs]]
path   = "{workspace}/**"
mode   = ["read", "write", "create", "delete"]
action = "allow"

# network rules
[[net]]
host   = "api.anthropic.com"
port   = 443
action = "allow"

[[net]]
host   = "*"
action = "ask"

# executable rules
[[exec]]
binary = "/usr/bin/git"
action = "allow"
```

`{workspace}` expands to the run's workspace root.
Before any rule is read, a built-in base allow grants the workspace all four fs modes (read, write, create, delete).
A policy that lists nothing therefore still lets the agent work in its project.
An agent that edits a project creates and deletes files constantly, and a stingier base would train operators to write broad allows.
Rules extend access beyond the workspace or carve restrictions inside it, such as a `deny` for `{workspace}/.git/**` placed above the base allow.

The base allow is a documented part of the effective ruleset, not a hidden exception to deny-by-default.
The session report echoes it, so the operator sees the full effective policy (FR-5, NFR-3).
A policy can override it with an earlier `deny`.

## 2. Predicate vocabulary (versioned)

The vocabulary is fixed and tied to `schema_version`.
A new predicate is a new schema version and a security-relevant change (ADR-0004).
Version 1 covers exactly what FR-7 requires:

| Family | Key(s) | Matches | Notes |
|---|---|---|---|
| `fs` | `path` (glob), `mode` (set) | filesystem decisions ([`syscalls.md`](syscalls.md) sections 3.1-3.2) | `mode` in `read`, `write`, `create`, `delete`. Metadata syscalls map to `write` |
| `net` | `host`, `port` | `connect` / `bind` decisions | matching semantics in section 2.2 |
| `exec` | `binary` (glob) | `execve` / `execveat` decisions ([`syscalls.md`](syscalls.md) section 3.3) | the binary path, resolved. The sole execution control (section 2.3) |

Every rule carries `action` in `allow`, `deny`, `ask`.
A rule with an unknown key, an unknown `action`, an unknown `mode`, or an unknown `schema_version` is a rejection (section 4), never ignored.

### 2.1 Glob syntax (fixed at slate 2)

`path` and `binary` are gitignore-style globs.
`*` matches within one path component, `**` crosses components, and `?` matches a single character.
A glob is anchored: after `{workspace}` and `~` expansion, it must match the entire resolved absolute path, never a substring.
Schema version 1 has no brace expansion and no character classes.
A fuller matcher would be a new schema version.

Recorded 2026-07-13 (ADR-0018 governs the hand-rolled matcher):

- `?` matches a single character within a component, and it never matches `/`.
- `**` is well-formed only as a whole path component (bounded by `/` or the ends of the pattern).
  `a**`, `**b`, `a**b`, and `***` are load-time rejections, per the strict gitignore rule.
- The characters `[`, `]`, `{`, `}`, and a leading `!` are load-time rejections, not literals.
  Version 1 has no classes, braces, or negation.
  A rule written with that syntax in mind would otherwise silently under-match, and in a `deny` rule that is a boundary the operator believes exists and does not.
  Accepting them later as real classes, in a new schema version, stays backward compatible.
  The reverse would not.
- An empty glob is a load-time rejection.

### 2.2 Host matching (fixed at slate 2)

ADR-0020 narrows what schema version 1 can enforce, because an IP address does not prove an arbitrary DNS name.
IP, CIDR, and `*` rules match the copied destination directly.
The supervisor resolves exact hostname rules into a short-lived address cache.
Suffix hostname rules still parse for compatibility.
An enforce run that contains one is rejected before spawn, until a DNS-observation or proxy design can bind a concrete queried name to the destination.

A `net` rule's `host` is one of an exact hostname, a `*.suffix` wildcard, an exact IP address, or a CIDR block.
IP and CIDR rules match the destination address in the child's `sockaddr` directly.
The supervisor enforces a hostname rule by resolving the rule's name itself at decision time, with a short-lived cache.
It matches the child's destination IP against the resolved set.
It never consults the child's own resolver, so a lying DNS answer inside the child cannot widen the allowlist.
[`escapes.md`](escapes.md) names the residual that this leaves (CDN address rotation, one IP serving several hosts).

Recorded 2026-07-13:

- The bare wildcard `host = "*"` is a fifth valid shape, the catch-all.
  It matches any destination.
- `*.suffix` matches strict subdomains only, the TLS-wildcard-certificate convention.
  `*.example.com` matches `api.example.com` and never `example.com`.
  Covering the apex takes one additional exact rule.
- Hostname matching is case-insensitive.
- Port 0 is a load-time rejection.

Amended 2026-07-23 for issue #26:

- Leash normalizes an IPv4-mapped IPv6 destination (`::ffff:a.b.c.d`) to IPv4 before it records or evaluates it.
  An IPv4 literal or CIDR rule then applies consistently to the same destination reached through an IPv4 or a dual-stack socket.
  A native IPv6 destination stays IPv6.
- Leash normalizes a rule `host` written in mapped form at load time by the same rule, so both sides of the comparison are canonical.
  `::ffff:1.2.3.4` loads as `1.2.3.4`.
  A mapped CIDR of `/96` or longer loads as the IPv4 block it covers (`::ffff:0:0/96` as `0.0.0.0/0`, `::ffff:1.2.3.0/120` as `1.2.3.0/24`).
  Normalizing the destination alone would leave a mapped-form rule that can never match.
  In a `deny` rule that is a boundary the operator believes exists and does not, the same silent under-match that section 2.1 rejects brace and class syntax to avoid.
- A mapped-form CIDR shorter than `/96` is a load-time rejection.
  It spans addresses outside the mapped block, so no single normalized form carries its intent, and section 4 rejects rather than guesses.
- The destination side is normalized in the `sockaddr` parse of the notify loop, and the rule side in `host` parsing in the policy loader.
  A mapped destination and a mapped-form rule are both canonical IPv4 before they meet.

### 2.3 One execution control (fixed at slate 2)

The `exec` table is the only spelling for execution control.
There is no `execute` value in `fs.mode`.
One syscall family gets one table and one first-match answer.
Two vocabularies that decide the same `execve` would reintroduce the ordering ambiguity that first-match-in-file-order exists to remove.

## 3. Evaluation

The engine is pure and total (ADR-0004, NFR-6).
It takes a fact in and returns a decision plus matched-rule id.
It does no IO, reads no child memory (it sees only the kernel-trusted typed fact, I4), and has no panic path.
Tests can exercise it exhaustively without a live child.

1. Select the table for the fact's family (`fs`, `net`, `exec`).
2. Walk the rules top to bottom.
   The first rule whose predicate matches the fact wins, and its `action` is the decision.
   First-match-in-file-order beats most-specific-match because a reader can evaluate it by eye.
   The decision for any request is "the first line that matches", which is diffable and reviewable (NFR-3).
   The cost is that ordering carries meaning.
   A broad `allow` placed above a specific `deny` shadows it, and the linter (section 5) warns on a fully shadowed rule.
3. If no rule matches, apply the base decision for the mode (ADR-0010).
   In enforce mode, deny (deny-by-default, FR-19).
   In record-only mode, allow.
   The built-in workspace base allow from section 1 acts as the lowest-priority `fs` allow, so both modes allow an unmatched in-workspace access.

In record-only mode, the engine still evaluates the policy and records what it would have decided.
It flags a would-deny in the trace and report (ADR-0010), but the action is always allowed.
The engine returns the same decision object in both modes.
The mode governs whether the supervisor enforces the decision or only records it, not what the engine computes.

## 4. Rejection is total and upfront

Leash rejects a policy that fails to parse, declares an unknown `schema_version`, or contains any unknown predicate key, `action`, or `mode`.
It rejects it before the run starts, and the run does not begin (FR-18).
There is no partial application: Leash loads a policy whole or not at all.
This is a fail-closed property (I3), because a silently half-applied policy would be a boundary the operator believes exists and does not.
Validation runs entirely before the child is spawned, in the preflight step ([`architecture.md`](architecture.md) section 5.1).
A bad policy therefore fails the run at the command line, never mid-run.

## 5. Linting (advisory, not enforcement)

Beyond rejection, the loader emits advisory warnings that do not stop the run:

- a rule shadowed entirely by an earlier one
- a `net` rule that names a host but no port
- an `fs` rule whose glob matches nothing under the reachable roots

These warnings help the operator keep a policy honest and diffable (NFR-3).
They are warnings, not errors, because a shadowed or empty rule is not unsafe, only confusing.

## 6. Landlock derivation

The policy-derived Landlock ruleset is the kernel backstop in enforce mode (ADR-0003).
Record-only mode applies no general policy ruleset (ADR-0010).
Snapshots exist only in enforce mode (ADR-0024), and their implicit state-root and cgroup denies (`implicit:state_root`, `implicit:cgroup`) are implemented.
This section describes only the policy derivation.

Leash derives the ruleset from the same policy, so the two enforcing layers cannot silently disagree.
The derivation is a coarsening, and its direction matters for correctness:

- Landlock must not deny what the policy allows or can allow.
  If the seccomp layer allows an access that the Landlock ruleset forbids, the kernel blocks a legitimate action and the layers contradict.
  So the derived ruleset grants the hull of the policy's permits.
  The hull is every filesystem hierarchy that any `allow` or `ask` rule (plus the workspace base allow) can permit, at the path-hierarchy granularity Landlock speaks.
  The hull includes `ask` because an approved ask becomes an allow, and a ruleset that excluded ask-able paths would block an approved action.
- The seccomp layer narrows within that hull.
  Landlock enforces "no filesystem access outside the union of granted hierarchies".
  The seccomp layer makes the fine-grained per-syscall, per-glob, per-mode decision.
  Defense in depth means that the coarse floor holds even if the fine layer has a gap (SR-3), not that the two are redundant.
- Network derivation is limited by what Landlock can express: TCP `connect`/`bind` ports only, not hosts (see [`syscalls.md`](syscalls.md) section 3.5).
  The derived net ruleset grants the union of ports that any `net` allow or ask rule permits.
  Host enforcement stays in the seccomp layer.
  This is the refined backstop rule of ADR-0013, not a gap in defense in depth.
  A boundary is backstopped in every dimension the kernel can express (here, the port).
  Where it cannot (TCP host identity), the seccomp layer enforces it alone and the residual is named.
  This is why the seccomp layer must get the host allowlist exactly right.
- `exec` derives the Landlock `FS_EXECUTE` right on the union of allowed binary paths.
  This is the enforcing control for program execution (`execve` cannot be injected, [`syscalls.md`](syscalls.md) section 3.3).

The derivation runs once, in preflight (enforce mode only), against the running Landlock ABI, with the handled rights masked to it.
Where the ABI cannot back a dimension that the policy uses, the degrade table in [`architecture.md`](architecture.md) section 5.1 governs.
The seccomp layer enforces that dimension, and the missing backstop is stamped into the trace, rather than the run being refused (ADR-0013).
The only hard refusal is below the kernel floor (ADR-0012).

A grant rooted at an exact file path keeps only the rights that are meaningful for a file (recorded 2026-08, #30).
Leash drops the directory-only rights that a mode derives (the `read` mode's `FS_READ_DIR`, the `create` mode's `FS_MAKE_*`) at ruleset build time, because the kernel rejects directory rights on a non-directory anchor.
Masking never widens a grant, so the hull stays a superset of what the policy permits.

## 7. Parameters fixed at slate 2

The parameters table in [`README.md`](README.md) records these as closed: glob syntax and anchoring (section 2.1), host matching (section 2.2, amended 2026-07-23 for issue #26), and the single `exec` execution control (section 2.3).
