# Leash - Documentation (the project's source of truth)

This directory is the deterministic brain of Leash.
Every structural decision the project makes is derived from, and recorded in, the documents here.
Code follows documentation, not the other way around.

## The governing rule

> No decision without a record. No code without a governing document.
>
> A change to what the system does is made in the spec first.
> A change to how it is built is made in the design first.
> A hard-to-reverse choice with real trade-offs is recorded as an ADR before it is implemented.
> The words used to describe any of it are fixed in CONTEXT.md.

Given the same governing documents, the same structure reproduces.
That reproducibility is what "deterministic" means here.
A contributor (human or model) can regenerate a decision by reading the docs, because the reasoning, not just the outcome, is written down.

## The document hierarchy

| Layer | Location | Answers | Changes when |
|---|---|---|---|
| Ubiquitous language | [`CONTEXT.md`](CONTEXT.md) | What does each term mean? | A domain term is coined or sharpened |
| Specification | [`spec/SPEC.md`](spec/SPEC.md) | What must the system do, and why? | A requirement is added or changed |
| Design | [`design/`](design/) | How is it built? | An implementation approach is chosen |
| Decisions (ADRs) | [`adr/`](adr/) | Why did we choose this over the alternative? | A hard-to-reverse trade-off is made |

Each layer references the ones above it by stable ID: requirement IDs like `FR-3`, decision IDs like `ADR-0004`, and glossary terms.
That ID web is the traceability that makes decisions auditable.

Work tracking is the execution layer on top of these docs: GitHub Issues and PRs.
[`process/work-tracking.md`](process/work-tracking.md) says how to set it up.
Knowledge lives here in `docs/`, work items live in the issue tracker, and the two are never merged.

## How work flows through it

1. Resolve open questions: settle every decision branch with the operator.
2. Record the resolution: a requirement in the spec, or an ADR, using the project's vocabulary.
3. Implement to the governing doc, test-first.
4. Review against both the standard and the spec.
5. Reconcile the docs with reality.

## Status

The spec is settled at v0.10 ([`spec/SPEC.md`](spec/SPEC.md)), and the design layer in [`design/`](design/) is frozen as of 2026-07-08.
The [root README](../README.md) gives the state of the implementation.

One spec item remains deferred on purpose: OQ-9 (the ARM64 target), closing on a real ARM64 need.
OQ-5 closed on 2026-07-13 into the concrete budget of NFR-2, from the M1 measurements.
No design parameter remains open.
The step-coalescing window closed at 250 ms from the M1 gap measurements (see the parameters table in [`design/README.md`](design/README.md)).
The first real agent-session trace is its confirming input.
