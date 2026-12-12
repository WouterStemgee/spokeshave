# Reports, trends and delta quality

Spokeshave is a tool, not a platform: trends and overviews come from **snapshots**, small JSON
files you keep where you like, and **reports** are static files rendered from them
([SPEC §9.1.11, §9.6](SPEC.md#96-ratings-objectives-and-trends)).

## Delta quality

`spokeshave delta <from> [<to>]` rates the code that changed between two revisions (`to` defaults
to `HEAD`):

| View | Rates |
|---|---|
| New code | files added |
| Changed code | files modified, before and after |
| New and changed code | both, checked against `objectives.new_and_changed_code` (default: the `maintainability` objective) |
| Removed code | files deleted |

```sh
spokeshave delta v1.4.0
spokeshave delta main feature --format json
```

Per file, it reports the **file rating** before and after, and the **risk change**: the file's
LOC times the change in its rating. Negative is worse.

- The file rating uses the unit properties and the file's own redundant lines.
- Whole files are rated, so leaving a touched file better counts.
- A missing side counts as the best rating, 5.5: a new file is compared with no code, and a
  deleted file leaves no code behind.

## Snapshots

`spokeshave snapshot` analyses the working tree and writes
`.spokeshave/snapshots/<commit>.json` (or `--output FILE`). A snapshot holds:

- the ratings and risk profiles of every model;
- the objective statuses (`met`, `not met`, `unknown`), the open-source ones included
  (`unknown` when the dimension was not measured, for vulnerabilities without network access or an
  offline OSV database);
- finding counts per model, status and severity;
- the open findings of the security, reliability and open-source models (by fingerprint), for
  process signals;
- the median time to resolve per model, from the triage ledger;
- the commits in the 90 days up to `HEAD`, for hotspots;
- the dependency inventory (package URLs and the manifests that declare them), for the library
  inventory of an overview;
- `project.metadata`, for overviews.

It also records whether there were uncommitted changes (Spokeshave's own `.spokeshave/` folder
does not count), and the repository's root commit, which tells two repositories with the same
folder name apart in an overview. A shallow clone has neither its root commit nor its history, so
its snapshots record no repository identity and no change activity. Commit snapshots, or keep
them as CI artifacts: run `spokeshave snapshot` on every merge to the main branch, for example.
A snapshot is written whole or not at all.

## Reports

`spokeshave report` renders a static report: HTML (self-contained, no scripts) or Markdown with
`--format markdown`. Write it with `--output report.html`.

- **One repository.** Without arguments, it combines the current analysis with the snapshots in
  `.spokeshave/snapshots/`; with arguments, it uses the snapshot files or folders given, alone.
  It shows:
  - ratings and their change;
  - objectives with their trend (improved, unchanged, worsened);
  - maintainability properties with risk profiles;
  - open findings;
  - a trend line per model;
  - process signals: open findings over time; per snapshot, the findings that are new, recurring
    (open again after they were resolved), still open, or resolved since the previous snapshot;
    and the median time to resolve, from the triage ledger.
- **Several repositories.** Given the snapshots of more than one repository (or `--overview`
  with snapshot files or folders), it renders an overview:
  - ratings per repository and objective progress, with `project.metadata`, which groups the
    rows;
  - systems with critical or high security, reliability or open-source findings;
  - improving and declining systems;
  - hotspots: change activity with the quality change;
  - the **library inventory**: every dependency with the repositories and versions that use it.
    Use it for questions such as "who uses this vulnerable version".

```sh
spokeshave report --output report.html
spokeshave report --overview --format markdown ../*/.spokeshave/snapshots/
```

Every value from a snapshot is escaped, so reports from snapshots made elsewhere are safe to open.
A snapshot must be a regular file (not a symbolic link) of at most 16 MB with the expected shape;
in a folder, other files are skipped with a warning. Ratings are shown, compared and trended
truncated to one decimal.

## Prioritised findings

`spokeshave findings --rank prioritized` puts every model's findings in one order, for deciding
what to do next. Tiers, best first:

1. security findings and vulnerable dependencies;
2. reliability findings;
3. duplication that overlaps other findings;
4. everything else, by severity and size.

Two things move a finding down one tier: its model's objective is already met, or its file has not
changed in `architecture.history_months`. A file changed on the current branch or in the working
tree goes to the top of its tier. Test files form a later tier of their own, and findings
already accepted or marked as false positives come last. Maintainability and architecture
findings in vendored, generated and other non-code files are left out; security, reliability and
open-source findings count wherever they are (a secret in a YAML file, a license in a manifest).

## Shared configuration

Several repositories can share objectives and settings through `extends`. It names a local file
(never a URL), resolved relative to the file that contains it, and chains go at most 5 levels
deep. Settings in the repository's own file win.

```toml
# spokeshave.toml
extends = "../platform-standards/spokeshave.toml"

[objectives]
maintainability = 4.0
```
