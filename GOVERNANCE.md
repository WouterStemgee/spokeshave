# Governance

Spokeshave is a young project with a small maintainer team. This document says how decisions are
made today and how that changes as the project grows.

## Roles

- **Users** run Spokeshave and report issues, false positives and ideas.
- **Contributors** submit pull requests, reviews, documentation, rule packs or language support.
- **Maintainers** (listed in [MAINTAINERS.md](MAINTAINERS.md)) review and merge pull requests,
  triage issues, cut releases and enforce the [Code of Conduct](CODE_OF_CONDUCT.md).

## How decisions are made

1. **Everyday changes** (bug fixes, docs, new rules within the existing model) are decided in the
   pull request. One maintainer approval and green CI are enough.
2. **Design changes** (anything that changes the measurement model, the findings schema, the hook
   contract, the configuration format, or adds a runtime dependency or a network call) need an
   [Architecture Decision Record](docs/adr/README.md) in the same pull request. The ADR is
   discussed in the pull request and merged together with the change, or rejected with a reason.
3. **Disagreements** are resolved by discussion aiming for consensus among maintainers. When that
   fails, the lead maintainer decides and records the reasoning in the ADR or issue.

While there is a single maintainer, that maintainer is the lead maintainer. Once there are three or
more maintainers, the lead maintainer role rotates yearly, or the maintainers adopt a written voting
procedure, whichever they agree on first.

## Becoming a maintainer

Contributors who have made sustained, high-quality contributions (code, reviews, triage or docs) for
at least three months can be nominated by any maintainer. A nomination passes when no maintainer
objects within 14 days. Maintainers who are inactive for twelve months move to emeritus status and
can return by asking.

## Changes to this document

Changes to this document follow the design-change process above.
