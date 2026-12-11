# 0006. An open, documented quality model and an open benchmark

- **Status**: Accepted
- **Date**: 2026-12-11

## Context

Commercial quality platforms rate maintainability, architecture and open-source health with risk
profiles per property, aggregated into star ratings calibrated against a private benchmark of
customer systems. The measurement method is described in published research, and some of the
values are published too: the risk-category edges, the limits a system must meet for 4 stars, and
how properties map onto ISO/IEC 25010 sub-characteristics appear in public guidance documents for
producers (SPEC §21). The full rating curves, the benchmark and some normalisations are not public,
and they are recalibrated yearly.

Spokeshave needs ratings so that agents and people can prioritise, set objectives and see trends.
Users coming from those platforms expect the familiar scale, categories and 4-star bar. Spokeshave
cannot, and should not try to, reproduce the unpublished parts.

## Decision

We will:

1. Use the published method: unit-level metrics, risk categories, LOC-weighted risk profiles,
   ratings from 0.5 to 5.5, sub-characteristics, and an overall rating (SPEC §9).
2. Use publicly published values, with citations, where they exist: risk-category edges, 4-star
   limits, sub-characteristic mappings, and open-source health risk classes.
3. Derive every value that is not published (the 5-, 3- and 2-star points) with one documented rule,
   and define our own metrics where a published one depends on unpublished normalisation (for
   example component entanglement uses the violation degree only).
4. Version all of this as a named model (`spokeshave-2026`) in the repository, overridable per
   repository, and mark ratings `uncalibrated` until calibrated.
5. Build an **open benchmark**: a published, reproducible list of open-source repositories at pinned
   commits, the measurement results, and the calibration script that derives the rating tables.
   Model versions are recalibrated from it, and every recalibration is an ADR.
6. Never claim that Spokeshave's ratings equal, approximate or certify any commercial rating, and
   say so wherever ratings are documented.

## Consequences

- Anyone can audit, reproduce and challenge every threshold, and trace each to its source.
- The familiar 4-star bar makes Spokeshave immediately meaningful to teams that already use it, even
  though measurement details (unit detection, LOC cleaning, dependency resolution) differ, so the
  same code can rate differently.
- Until the open benchmark ships, ratings away from the 4-star point are approximations.

## Alternatives considered

- **Invent all thresholds**: no anchor in established practice, and unfamiliar to users.
- **Reverse-engineer unpublished curves**: not reliably possible, not ours to take, and it would
  imply an equivalence we cannot guarantee.
- **No ratings, only raw findings**: loses prioritisation, objectives and trends, which are core to
  how teams use these tools.
