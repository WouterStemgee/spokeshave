# Contributing to Spokeshave

Thanks for helping. Spokeshave is a measurement tool, so the bar is correctness first: a wrong
number or a noisy finding costs every user's agent time on every turn. This guide explains how to
get set up and what a pull request needs.

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- **Small fixes** (typos, docs, an obvious bug with a test): open a pull request directly.
- **Anything larger** (a new rule, a new language, a new integration, a changed default): open an
  issue first, so we can agree on the approach before you invest time.
- **Design changes** need an [Architecture Decision Record](docs/adr/README.md). See
  [GOVERNANCE.md](GOVERNANCE.md) for what counts as one.
- Read the [specification](docs/SPEC.md). Code that disagrees with the spec is a bug in one of
  them; fix the spec in the same pull request if the spec is what's wrong.

Issues labelled [`good first issue`](https://github.com/WouterStemgee/spokeshave/labels/good%20first%20issue)
are scoped for newcomers.

## Development setup

You need [uv](https://docs.astral.sh/uv/) and Git. uv installs the right Python for you.

```bash
git clone https://github.com/WouterStemgee/spokeshave.git
cd spokeshave
uv sync
```

Everyday commands:

```bash
uv run pytest                 # tests
uv run ruff check             # lint
uv run ruff format            # format (CI runs `ruff format --check`)
uv run mypy                   # type check (strict)
uv run spokeshave --help      # run the CLI from your checkout
```

CI runs the same commands on Linux, macOS and Windows. A pull request is mergeable when all checks
are green.

## Making a change

1. Fork the repository and create a branch from `main`.
2. Write the test first where you can. Measurement code needs fixtures: a small source file plus the
   expected metrics, under `tests/fixtures/`.
3. Keep the change focused. Unrelated refactors go in their own pull request.
4. Update the docs and the [changelog](CHANGELOG.md) (`Unreleased` section) for user-visible
   changes.
5. Open the pull request and fill in the template.

### Commit messages

We use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`,
`test:`, `refactor:`, `perf:`, `build:`, `ci:`, `chore:`. Pull requests are squash-merged, so the
pull request title becomes the commit message on `main` and must follow the same format.

### Adding a language

Language support has two layers (see [SPEC §8](docs/SPEC.md#8-language-support)):

1. **Unit metrics** (size, complexity, parameters) come from the unit extractor. Add the language,
   then fixtures covering functions, methods, constructors, lambdas and nested units.
2. **Dependency extraction** (imports and references for the architecture graph) needs a resolver
   for the language. Add fixtures with a small multi-file project and the expected edges.

A language is listed as supported only when both layers have fixtures.

### Adding or changing a rule

Every rule has an ID, a model, a default severity, a documented threshold and fix guidance (see
[SPEC §10](docs/SPEC.md#10-findings)). Rule IDs are stable: renaming one is a breaking change.

## Using AI coding assistants

You may use AI assistants to contribute. You are responsible for every line you submit: you must
understand it, be able to explain it, and have run the tests. Please mention substantial AI
assistance in the pull request description. Low-effort, unreviewed generated pull requests will be
closed.

The repository's [AGENTS.md](AGENTS.md) tells coding agents how to work here.

## Licensing of contributions

Spokeshave is licensed under the [Apache License 2.0](LICENSE). As stated in section 5 of that
license, any contribution you intentionally submit is licensed under the same terms, without any
additional terms or conditions. There is no CLA. Only submit work you have the right to license
this way.

## Reviews

Maintainers aim to give a first response to pull requests within a week. Reviews focus on
correctness, the spec, tests and the agent-facing output. Expect questions about false-positive
risk: a rule that is right 90% of the time is often not good enough to show an agent on every turn.
