# 0005. Judge changes against the base revision, not a stored baseline

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

A change check must report only what the change made worse; old debt is not news to an agent
working on something else. Tools typically do this with a stored baseline snapshot of existing
findings. In practice baselines:

- go stale as soon as `main` moves, after which unrelated old findings show up as "new",
- must be regenerated, often by running the full test suite,
- live either in the repository (noisy diffs, merge conflicts) or on one machine (missing in fresh
  clones and worktrees).

Git already stores the "before" picture: the base revision of the change.

## Decision

We will judge a change by measuring the changed files twice: as they are in the working tree, and
as they were at the base revision (read with `git show <base>:<path>`, never checked out). Units,
clones and dependency edges are matched between the two versions, and a finding is raised only
where the change made something worse (SPEC §11).

The base revision is the merge base of `HEAD` and the configured base branch (SPEC §7). Stored
snapshots are still used, but only for repository-wide trends and ratchets (`spokeshave snapshot`),
never for judging a change.

## Consequences

- No baseline to create, refresh or share; works the same in clones, worktrees and CI.
- Measuring the base version doubles parsing work for changed files only; within budget (SPEC §17).
- Cross-file properties (duplication, dependency cycles, coupling) need the base state of files
  that did not change too. We compute those from the base tree lazily and cache them by tree hash.
- Matching units between versions needs care (renames, moved code). SPEC §11.2 defines it.

## Alternatives considered

- **Stored baseline file**: see the problems above.
- **Report everything in changed files**: floods the agent with debt it did not create and makes it
  wander into unrelated refactors.
