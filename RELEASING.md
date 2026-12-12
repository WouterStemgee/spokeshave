# Releasing

Releases are cut by maintainers from `main`. Every release is built and signed in GitHub Actions;
nothing is published from a laptop.

## Steps

1. Make sure `main` is green and `CHANGELOG.md` lists everything under `Unreleased`.
2. Open a pull request that:
   - sets the version in `pyproject.toml` (for example `0.2.0`) and runs `uv lock`,
   - moves the `Unreleased` entries to a new section `## [0.2.0] - YYYY-MM-DD`,
   - updates the plugin to the same version: the `version` fields of
     `plugins/spokeshave/.claude-plugin/plugin.json`, `plugins/spokeshave/.codex-plugin/plugin.json`
     and `.claude-plugin/marketplace.json`, `SPOKESHAVE_PLUGIN_VERSION` in
     `plugins/spokeshave/bin/spokeshave-run`, and the `@v<version>` install commands in the
     READMEs and `docs/agents.md`. Between releases the plugin keeps the latest released version,
     so its install commands always name a tag that exists.
3. Merge it, then tag the merge commit and push the tag:

   ```bash
   git switch main && git pull --ff-only
   git tag -a v0.2.0 -m "v0.2.0"    # use -s instead of -a to sign the tag
   git push origin v0.2.0
   ```

4. The [release workflow](.github/workflows/release.yml) checks that the tag matches the package
   version, runs the tests, builds the wheel and sdist, attests their provenance, and creates the
   GitHub release with the files attached.
5. After the release, open a pull request that sets the version to the next development version
   (for example `0.3.0.dev0`).

## PyPI

Publishing to PyPI uses [trusted publishing](https://docs.pypi.org/trusted-publishers/), so no API
token is stored anywhere. It is switched off until a maintainer with a PyPI account has:

1. created a pending trusted publisher on PyPI for project `spokeshave`, repository
   `WouterStemgee/spokeshave`, workflow `release.yml`, environment `pypi`;
2. created the `pypi` environment in the repository settings (with required reviewers);
3. set the repository variable `PYPI_PUBLISHING` to `true`.

Until then, releases are installable from GitHub:

```bash
uv tool install git+https://github.com/WouterStemgee/spokeshave@v0.2.0
```
