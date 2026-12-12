# Open-source health

Open-source health is a findings-based model ([SPEC §9.5](SPEC.md#95-open-source-health)): an
inventory of the third-party dependencies a system ships, a risk per dependency and dimension, and
ratings. This page describes what this version measures.

```sh
spokeshave open-source                          # the inventory, risks, ratings and AI technologies
spokeshave open-source --format json
spokeshave sbom --format cyclonedx-json --output bom.json
spokeshave findings --model open-source
```

Agents ask the `opensource_get_risks` MCP tool.

## Inventory

Spokeshave reads manifests and lockfiles as data. It never runs a package manager, so the inventory
works offline and cannot run install scripts.

| Ecosystem | Manifests | Lockfiles |
|---|---|---|
| npm, pnpm, Yarn | `package.json` (with workspaces and catalogs) | `package-lock.json`, `npm-shrinkwrap.json` (versions 1 to 3), `pnpm-lock.yaml` (versions 5 to 9), `yarn.lock` (classic and Berry) |
| Bower, LibMan | `bower.json`, `libman.json` | (no lockfile) |
| Python | `pyproject.toml` (PEP 621 and Poetry), `Pipfile`, `requirements*.txt` | `uv.lock`, `poetry.lock`, `pdm.lock`, `pylock.toml`, `Pipfile.lock` |
| Maven, Gradle, Ivy, sbt | `pom.xml`, `build.gradle`, `build.gradle.kts` (with `gradle/libs.versions.toml` catalogs and bundles), `ivy.xml`, `build.sbt` | `gradle.lockfile` |
| Go | `go.mod` | (`go.sum` pins `go.mod`) |
| Rust | `Cargo.toml` | `Cargo.lock` |
| PHP | `composer.json` | `composer.lock` |
| Ruby | `Gemfile` | `Gemfile.lock` |
| .NET | `*.csproj`, `*.fsproj`, `*.vbproj` | `packages.lock.json` |
| Swift | `Package.swift` | `Package.resolved` |
| Dart | `pubspec.yaml` | `pubspec.lock` |
| Elixir | `mix.exs` | `mix.lock` |

**Rules:**

- **Production only.** Development, test, `provided`, build-time and annotation-processor
  dependencies are left out: npm `devDependencies`, Python dependency groups and extras, Maven
  `test`/`provided` scopes, Gradle `test*`/`compileOnly`/`annotationProcessor` configurations,
  Cargo `dev-dependencies`/`build-dependencies`, Gemfile `development`/`test` groups, .NET
  `PrivateAssets="all"`, Dart `dev_dependencies`, Mix `only: [:dev, :test]`.
- **Manifest and lockfile.** A manifest is resolved by the nearest lockfile in its folder or above
  (a workspace root). The manifest's production dependencies are the direct ones. The transitive
  ones are those reachable from them through the lockfile's own dependency lists, so packages that
  only development tools need stay out. Peer dependencies are not followed: whoever depends on the
  package provides them.
- **Without a readable lockfile**, a manifest counts with its declared ranges, and the
  dependencies get `low` management risk in ecosystems that can lock. A fully pinned requirements
  file counts as locked.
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
| Stability | yes | `medium` for a pre-release (alpha, beta, rc, dev, snapshot, milestone) or a `0.x` version |
| Management | yes | `high` for an unmanaged dependency; `low` for a declaration without a lockfile where the ecosystem has one |
| Vulnerability, freshness, activity | not yet | need OSV and deps.dev data (next release) |

Dimensions without data are `not measured`, never `none`.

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

Risks you accept are excluded in configuration, each with a reason. Excluded risks do not count in
ratings or findings. Open-source findings have no triage status.

```toml
[open_source]
exclude = [
  { purl = "pkg:npm/left-pad", dimension = "management", reason = "vendored on purpose until #42" },
  { license = "GPL-3.0-only", reason = "internal tool, not distributed" },
  { path = "tools/**", reason = "build scripts only" },
]
```

An entry names a `purl` (with a version: only that version), a manifest `path` glob, a `license`, a
`dimension`, or several of these. `advisory` entries apply to single vulnerabilities, once
vulnerabilities are measured.

## Ratings

- **License:** steps — 5.5 when every dependency is `none`; 3.5 (4★) with at most three `low` and
  nothing worse.
- **Management:** the percentage of unmanaged dependencies on the scale 3 / **6** / 9 / 13.5.
- **Overall:** the minimum of the vulnerability rating and the geometric mean of the other rated
  dimensions. Stability is reported, not rated.

## SBOMs

**Export.** `spokeshave sbom` writes CycloneDX 1.6 JSON, or SPDX 2.3 JSON with
`--format spdx-json`. It covers the whole inventory, transitive dependencies included. Each
component has:

- its package URL;
- evidence: the manifest that declares it;
- `spokeshave:transitive` and `spokeshave:managed`;
- one `spokeshave:risk:<dimension>` property per measured dimension.

The root carries `spokeshave:ratings:<dimension>`. The serial number and timestamp come from the
revision and the content, so the same commit gives the same document.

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
