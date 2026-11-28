# Work Tracking Setup: GitHub Issues and Projects

This runbook says how Leash tracks work and how to set the tracking system up from scratch.
Follow it top to bottom, and the tracking system is reproducible, not hand-assembled.

## Two layers, never merged

| Layer | Lives in | Holds | Mutable? |
|---|---|---|---|
| Knowledge | `docs/` (spec, ADRs, `CONTEXT.md`) | why, and what must be true | ADRs are immutable, spec IDs are append-only |
| Work | GitHub Issues and PRs | what to do, and its state | fully mutable and ephemeral |

The docs are the source of truth.
Issues are the execution log: flow, not truth.
Never put a decision in an issue and nowhere else.
If grilling an issue produces a decision, record it in the spec or an ADR, and the issue then references the ID.

## The traceability chain

```
ADR-0004  ──justifies──▶  FR-6 (spec)  ──implemented by──▶  Issue #12  ──closed by──▶  PR #13  ──cites──▶  FR-6
  (why)                     (what)                            (work)                   (change)
```

Every issue names the requirement IDs that it implements.
Every PR cites the same IDs and closes its issue.
Review checks the diff against those IDs.
Any line of code therefore traces up to the requirement and the decision that justify it.

---

## One-time setup (run in the fresh repo)

Prerequisites: the repo exists on GitHub, and the `gh` CLI is installed and authenticated (`gh auth login`).

### Step 1: Labels

The label set is lean, with four axes: type, change-control tier (how much scrutiny a change needs, 0 to 3), area (from the module map), and status.
The `agent-ready` and `human-only` labels route work between the operator and an agent.

```bash
# type
gh label create "type:feature"  -c "#1d76db" -d "New capability" --force
gh label create "type:bug"      -c "#d73a4a" -d "Something broken" --force
gh label create "type:security" -c "#b60205" -d "Touches an enforced control / threat model" --force
gh label create "type:spike"    -c "#5319e7" -d "Time-boxed investigation" --force
gh label create "type:docs"     -c "#0e8a16" -d "Spec/ADR/design/docs only" --force
gh label create "type:chore"    -c "#c5def5" -d "Tooling, CI, deps" --force

# change-control tier (0 cosmetic, 1 ordinary, 2 security-relevant, 3 architectural)
gh label create "tier:0" -c "#ededed" -d "Cosmetic" --force
gh label create "tier:1" -c "#c2e0c6" -d "Ordinary behavior" --force
gh label create "tier:2" -c "#fbca04" -d "Security-relevant" --force
gh label create "tier:3" -c "#e99695" -d "Architectural / boundary-relaxing" --force

# area (module map)
for a in policy supervisor recorder snapshot sandbox cli; do
  gh label create "area:$a" -c "#bfd4f2" -d "$a module" --force
done

# status / routing
gh label create "status:needs-decision" -c "#d876e3" -d "Blocked on a decision (grill it)" --force
gh label create "status:blocked"        -c "#000000" -d "Blocked on another issue" --force
gh label create "agent-ready"           -c "#0e8a16" -d "Self-contained; an agent can take it" --force
gh label create "human-only"            -c "#5319e7" -d "Requires human judgement/credentials; do not assign to an agent" --force
```

The `human-only` label exists because some work must not go to an agent.
That includes relaxing a security boundary (tier:3), anything that touches real credentials or money in your pipeline, and final release sign-off.
The label keeps the agentic workflow safe by default.

### Step 2: Milestones (the roadmap phases)

Create one milestone per roadmap phase.

```bash
gh api repos/:owner/:repo/milestones -f title="M0 · Spike"        -f description="Design/spec; supervisor spike" >/dev/null
gh api repos/:owner/:repo/milestones -f title="M1 · Recorder"     -f description="v0.1: record file/proc/net events" >/dev/null
gh api repos/:owner/:repo/milestones -f title="M2 · Enforcement"  -f description="Policy + Landlock + escape suite" >/dev/null
gh api repos/:owner/:repo/milestones -f title="M3 · Time travel"  -f description="Snapshot / rewind / diff / TUI" >/dev/null
gh api repos/:owner/:repo/milestones -f title="M4 · Depth"        -f description="Hardening, benchmarks, v1.0" >/dev/null
```

### Step 3: Issue and PR templates

Create these files in the repo, so they are versioned like everything else.

`.github/ISSUE_TEMPLATE/work-item.md`:

```markdown
---
name: Work item
about: A vertical slice of work implementing one or more requirements
labels: []
---

## Requirement(s)
<!-- The spec ID(s) this implements, e.g. FR-6, NFR-9. Link to docs/spec/SPEC.md.
     If there is no governing requirement yet, this issue is `status:needs-decision`
     — grill it into the spec first. -->

## Outcome
<!-- One shippable behavior, from the operator's perspective. A vertical slice,
     not a micro-task. If it needs more than ~a few sessions, split it. -->

## Acceptance criteria
<!-- How we'll know it's done, by observation, not by reading the diff.
     For type:security, list the escape tests that MUST pass (NFR-5). -->
- [ ]

## Change-control tier
<!-- 0–3. Round up when unsure. -->

## Notes / dependencies
<!-- Blocking issues, relevant ADRs, design sections. -->
```

`.github/pull_request_template.md`:

```markdown
## What & why
Implements: <!-- FR-x / NFR-x / ADR-xxxx -->
Closes: #<!-- issue number -->

## Change-control tier
<!-- 0–3. Tier ≥2 requires the security checklist below. -->

## Evidence
- [ ] Behavior verified by observation, not just "it compiles"
- [ ] Tests written first, at agreed seams

## Security checklist (tier ≥ 2)
- [ ] Escape-attempt tests pass for every control claimed (NFR-5)
- [ ] Fails closed on error/timeout (FR-9)
- [ ] Child cannot touch the log / decision path (ADR-0002)
- [ ] Every `unsafe` has a `// SAFETY:` note

## Docs
- [ ] Spec/ADR/CONTEXT.md updated if this changed a decision or a term
```

### Step 4: Projects board

```bash
# Create a user/org project (v2). Adjust --owner to your GitHub handle.
gh project create --owner "@me" --title "Leash"
```

Then, in the UI, add a Board view with the columns Backlog, Ready, In progress, In review, and Done.
Enable the built-in workflows "Item added to project: Backlog", "PR merged: Done", and "Issue closed: Done".
Link the repo so new issues auto-add.
The board is optional sugar over issues, so skip it if it is noise.

### Step 5: Seed the initial backlog from the spec

Do not mass-create issues for unresolved work.
Seed only what is real now:

1. Create one `type:docs` issue per open question (OQ-1 to OQ-8), label it `status:needs-decision`, and set milestone M0.
   Closing the issue means grilling it into the spec.
2. Once the spec is settled, create one `agent-ready` `type:feature` issue per M1 (Recorder) vertical slice, each citing its FR IDs.

```bash
# example: seed the open-question issues
gh issue create -t "Decide OQ-1: what is a \"step\"?" \
  -b "Resolve SPEC.md section 11 OQ-1 with the operator; record as requirement/ADR." \
  -l "type:docs,status:needs-decision" -m "M0 · Spike"
# …repeat for OQ-2…OQ-8
```

---

## Conventions

- An issue is a vertical slice: one shippable behavior that cites requirement IDs.
  It is never a micro-task, so no issue exists to rename a variable.
- No work without a governing requirement.
  If an issue has no FR, NFR, or ADR to cite, it is `status:needs-decision`, and you resolve it into the spec first.
  This enforces "no decision without a record" at the tracker.
- Use one branch per issue.
  The PR closes the issue (`Closes #N`) and cites the requirement IDs.
  Merge only when review passes on both axes (standards and spec).
- Commits are small and single-purpose, and the message names the tier for tier 2 or higher.
- `agent-ready` marks a self-contained slice that a coding agent can take from the issue and open a PR for.
  `human-only` marks tier:3 work, credential or money work, and release sign-off, which the operator does.
- Settled investigations get distilled from the closed bug issue into the project's investigation record, the curated index of settled fights.
  The issue is the raw thread, and the record entry is the lesson.

## How the agentic loop runs

1. File an `agent-ready` issue that cites requirements.
2. Assign the agent.
   It reads the issue and the governing docs, implements test-first, and opens a PR that cites the IDs.
3. CI and review run.
   The operator reviews the PR, especially the security checklist for tier 2 or higher.
4. Merge closes the issue and, through board automation, moves it to Done.
5. Anything that changed a decision is already in an ADR or the spec, because the PR checklist required it, so the docs stay current.
