# Open-source health

Open-source health is a findings-based model ([SPEC §9.5](SPEC.md#95-open-source-health)): an
inventory of the third-party dependencies a system ships, a risk per dependency and dimension, and
ratings. This page describes what this version measures.

```sh
spokeshave open-source                          # the inventory, risks, ratings and AI technologies
spokeshave --network open-source                # also vulnerabilities, freshness and activity
spokeshave open-source --format json
spokeshave sbom --format cyclonedx-json --output bom.json
spokeshave findings --model open-source
spokeshave check --models open-source           # what a change does to the dependencies
```

Agents ask the MCP tools `opensource_get_risks` and `opensource_get_vulnerabilities`. The
`triage-findings` skill plans upgrades with the `dependency-researcher` agent.

## Inventory

Spokeshave reads manifests and lockfiles as data. It never runs a package manager, so the inventory
works offline and cannot run install scripts.

| Ecosystem | Manifests | Lockfiles |
|---|---|---|
| npm, pnpm, Yarn | `package.json` (with workspaces and catalogs) | `package-lock.json`, `npm-shrinkwrap.json` (versions 1 to 3), `pnpm-lock.yaml` (versions 5 to 9), `yarn.lock` (classic and Berry) |
| Bower, LibMan | `bower.json`, `libman.json` | (no lockfile) |
| Python | `pyproject.toml` (PEP 621 and Poetry), `Pipfile`, `requirements*.txt`, `requirements/*.txt` and the files they include with `-r` | `uv.lock`, `poetry.lock`, `pdm.lock`, `pylock.toml`, `Pipfile.lock` |
| Maven, Gradle, Ivy, sbt | `pom.xml`, `build.gradle`, `build.gradle.kts` (with `gradle/libs.versions.toml` catalogs and bundles), `ivy.xml`, `build.sbt` | `gradle.lockfile` |
| Go | `go.mod` | (`go.sum` pins `go.mod`) |
| Rust | `Cargo.toml` | `Cargo.lock` |
| PHP | `composer.json` | `composer.lock` |
| Ruby | `Gemfile` | `Gemfile.lock` |
| .NET | `*.csproj`, `*.fsproj`, `*.vbproj`, with the `Directory.Build.props` files above them | `packages.lock.json` |
| Swift | `Package.swift` | `Package.resolved` |
| Dart | `pubspec.yaml` | `pubspec.lock` |
| Elixir | `mix.exs` | `mix.lock` |

**Rules:**

- **Production only.** Development, test, `provided`, build-time and annotation-processor
  dependencies are left out: npm `devDependencies`, Python dependency groups and extras, Maven
  `test`/`provided` scopes, Gradle `test*`/`compileOnly`/`annotationProcessor` configurations
  (in `gradle.lockfile`, only runtime classpaths of non-test variants count), Cargo
  `dev-dependencies`/`build-dependencies`, Gemfile `development`/`test` groups, .NET
  `PrivateAssets="all"`, Dart `dev_dependencies`, Mix `only: [:dev, :test]`. Requirement files
  named for development (a `dev`, `test`, `docs`, `lint` or `ci` word in the name) are skipped.
- **Manifest and lockfile.** A manifest is resolved by the nearest lockfile in its folder or above
  (a workspace root). The manifest's production dependencies are the direct ones. The transitive
  ones are those reachable from them through the lockfile's own dependency lists, so packages that
  only development tools need stay out. A manifest that declares no production dependencies has
  none, whatever its lockfile holds; a gem library's own runtime dependencies (the `PATH` section
  of `Gemfile.lock`) count as direct. Declared dependencies that the lockfile does not have (a
  manifest changed since it was locked, or a nested project it does not cover) count with their
  declared ranges, unless the lockfile provides them otherwise (Composer `provide`, git gems) or
  they are the repository's own packages (workspace members). Peer dependencies are not
  followed: whoever depends on the package provides them.
- **One package in several manifests** is one dependency that keeps every manifest that declares
  it.
- **Without a lockfile**, a manifest counts with its declared ranges, and the dependencies get
  `low` management risk in ecosystems that can lock. A range is never looked up as a version: a
  bare Cargo `1`, an npm `4.17` or a Swift `from:` is a range, while npm `1.2.3`, Cargo `=1.2.3`
  and NuGet `1.2.3` (the version NuGet resolves to) are versions. A locked entry that is not a
  version, such as a git URL or a branch, is never sent anywhere. A fully pinned requirements file
  counts as locked. A lockfile that exists but cannot be read (malformed, or larger than 32 MiB)
  is noted; its manifest counts with its ranges but is not reported as unlocked.
- **Transitive dependencies** count only with `open_source.transitive = true`, and then only for
  vulnerability and license risk.
- **Internal packages** are left out: workspace and path dependencies, local `replace` directives
  in `go.mod`, Gemfile `path:` gems.

Every dependency is identified by its package URL (`pkg:npm/%40scope/name@1.2.3`).

**Unmanaged dependencies** are third-party files copied into the repository: `.jar` and `.dll`
files, and JavaScript libraries recognised by their header comment (for example
`/*! jQuery v3.6.0`). Build-tool launchers (`gradle-wrapper.jar`) and dependency or build folders
are skipped.

**Known limits:**

- `pubspec.lock` and `Package.resolved` do not record which package needs which, so their
  transitive dependencies may include those of development dependencies.
- `go.mod` does not separate test-only modules.
- Gradle versions written as `$variable` are not resolved.

## Risk dimensions

| Dimension | Measured in this version | How |
|---|---|---|
| License | when a lockfile or SBOM records the license (npm, Composer, SBOMs) | the license's risk class, or your policy |
| Stability | yes; withdrawn versions with network access | `medium` for a pre-release (alpha, beta, rc, dev, snapshot, milestone, or any SemVer `-` suffix) or a `0.x` version; `high` for a version its registry withdrew (yanked, retracted, retired or deprecated) |
| Management | yes | `high` for an unmanaged dependency; `low` for a declaration without a lockfile where the ecosystem has one |
| Vulnerability | with network access, or an offline OSV database | the highest severity band of the advisories affecting the version in use |
| Freshness | with network access | how long a newer release has been available, measured to the committer date of `HEAD`: `none` latest, `low` up to 1 year, `medium` over 1, `high` over 2, `critical` over 3.5 years |
| Activity | with network access | time since the project's latest release: `none` up to 1 year, `low` over 1, `medium` over 2, `high` over 4, `critical` over 5.5 years, or deprecated, discontinued or abandoned at the registry |

Dimensions without data are `not measured`, never `none`.

### Network access and vulnerabilities

Spokeshave never goes online on its own. `--network` (for one run) or `network.enabled = true`
allows it to contact:

- `api.osv.dev` for vulnerabilities;
- `api.deps.dev` for release history and licenses (npm, PyPI, Maven, Go, Cargo, NuGet, RubyGems);
- the registries of Composer (Packagist), pub and Hex.

It sends only package identifiers (ecosystem, name, version). It never sends packages that match
`open_source.blocklist` (regular expressions for internal package names), which stay
`not measured`. Responses are cached in the user cache directory for 24 hours.

Without network access, point `open_source.osv_database` at an offline OSV database downloaded
by OSV-Scanner (its `<ecosystem>/all.zip` files) for vulnerabilities.

**Vulnerability severity** comes from the advisory's CVSS vector: v4.0 when present, else v3.x,
scored by Spokeshave's own calculator. It matches every v3.0, v3.1 and v4.0 score in NVD's 2020 to
2025 feeds. Without a vector, the advisory database's own rating is used; without either,
`medium`.

Each vulnerable dependency reports its fixed, next and latest versions with release dates.
Vulnerabilities also appear among the security findings as
`security/spokeshave-open-source/<advisory>`, with CWE-1395 (dependency on a vulnerable
third-party component), and can be triaged there. They have no remediation deadline yet.

**Freshness and activity** count only releases published up to the committer date of `HEAD`, so a
commit always gives the same answer.

### License policy

The default classes follow the published guidance:

- `critical`: AGPL;
- `high`: CC-BY-NC, CC-BY-NC-ND, CC-BY-SA, and unknown licenses;
- `medium`: GPL, MPL, CC-BY-ND;
- `low`: LGPL, CDDL, EPL;
- `none`: MIT, BSD, Apache, ISC and similar permissive licenses.

For an SPDX expression, `OR` takes the least restrictive choice and `AND` the most restrictive.

Point `open_source.license_policy` at a TOML file to use your own classes:

```toml
unknown = "high"          # licenses the policy does not name

[licenses]
"MIT" = "none"
"Apache-2.0" = "none"
"GPL-*" = "high"          # `*` patterns; an exact identifier wins over a pattern
"LicenseRef-Internal" = "none"
```

### Exclusions

Release ages are measured to the committer date of `HEAD`; in a repository without commits they
are not measured, so the same sources always give the same result.

Risks you accept are excluded in configuration, each with a reason. Excluded risks do not count in
ratings or findings. Open-source findings have no triage status. An `advisory` entry excludes one
advisory, by its ID or an alias. An entry with a `license` and no `dimension` excludes the license
risk only, never a vulnerability. The license is the one from the lockfile, or else the registry's.
A `path` entry covers a dependency only when every manifest that declares it matches. Empty
selectors are refused.

```toml
[open_source]
exclude = [
  { purl = "pkg:npm/left-pad", dimension = "management", reason = "vendored on purpose until #42" },
  { license = "GPL-3.0-only", reason = "internal tool, not distributed" },
  { path = "tools/**", reason = "build scripts only" },
]
```

An entry names a `purl` (with a version: only that version), a manifest `path` glob, a `license`, a
`dimension`, an `advisory`, or several of these.

## Ratings

- **License:** steps — 5.5 when every dependency is `none`; 3.5 (4★) with at most three `low` and
  nothing worse.
- **Vulnerability:** steps: 5.5 without known vulnerabilities, and 3.5 (4★) with nothing above
  `medium`.
- **Freshness** and **activity:** the percentages of dependencies beyond each age, each rated on
  its own scale, minimum taken (SPEC §9.5.3).
- **Management:** the percentage of unmanaged dependencies on the scale 3 / **6** / 9 / 13.5.
- **Overall:** the minimum of the vulnerability rating and the geometric mean of the other rated
  dimensions. Stability is reported, not rated.

## SBOMs

**Export.** `spokeshave sbom` writes CycloneDX 1.6 JSON, or SPDX 2.3 JSON with
`--format spdx-json`. It covers the whole inventory, transitive dependencies included. Each
component has:

- its package URL, and a `bom-ref` that is the package URL, numbered when two manifests declare
  the same package with different ranges;
- evidence: the manifest that declares it;
- `spokeshave:transitive` and `spokeshave:managed`;
- one `spokeshave:risk:<dimension>` property per measured dimension.

The root carries `spokeshave:ratings:<dimension>`, and the dependency graph lists what each
component needs, as its lockfile records it. The serial number and timestamp (the commit date, in
UTC) come from the revision and the content, so the same commit gives the same document.

**Import.** CycloneDX and SPDX JSON files are imported from `.spokeshave/sbom/*.json` and from the
paths in `open_source.sbom`. They are merged with the scan, or replace it with
`open_source.source = "sbom"`; unmanaged files are still scanned. Files behind symbolic links or
outside the repository are skipped.

## AI technology inventory

The inventory is also matched against a curated, versioned list of AI technologies
(`src/spokeshave/data/ai-technologies.toml`):

- generative AI SDKs;
- machine-learning libraries;
- agent frameworks;
- AI protocols (MCP, A2A);
- AI infrastructure clients (vector stores, model serving, observability).

Each technology is reported with its packages and the manifests that declare them. The AI
inventory never affects a rating. Additions to the list are welcome as pull requests.

## In the change check

`spokeshave check --models open-source` looks at the dependencies a change adds or upgrades. A
dependency violates an objective when its risk is above one of these:

- `open_source_max_severity` for vulnerabilities (default `high`: a critical vulnerability
  violates it);
- `open_source_max_license_risk`;
- `open_source_max_freshness_risk`.

The verdict fails only when a newer version fixes the violation. Violations without a fix (a
license, or a vulnerability without a fixed version) are reported as `needs investigation`.

