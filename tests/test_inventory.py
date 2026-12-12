"""The dependency inventory, per ecosystem (SPEC §9.5.1): production dependencies only, direct ones
marked, and transitive ones reachable from them through the lockfile."""

from __future__ import annotations

import json

from spokeshave.inventory import inventory


def _purls(files: dict[str, str], *, direct_only: bool = False) -> set[str]:
    found, notes = inventory({path: text.encode() for path, text in files.items()})
    assert notes == []
    return {item.purl for item in found if item.direct or not direct_only}


def _direct(files: dict[str, str]) -> set[str]:
    return _purls(files, direct_only=True)


# -- npm, pnpm, Yarn ----------------------------------------------------------------------------


PACKAGE_JSON = json.dumps(
    {
        "dependencies": {"express": "^4.18.0", "shared": "workspace:*"},
        "devDependencies": {"jest": "^29"},
    }
)


def test_package_lock_leaves_out_development_and_workspace_packages() -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"express": "^4.18.0"}},
            "node_modules/express": {
                "version": "4.18.2",
                "license": "MIT",
                "dependencies": {"accepts": "~1.3.8"},
                "optionalDependencies": {"fsevents": "2.3.3"},
            },
            "node_modules/accepts": {"version": "1.3.8"},
            "node_modules/jest": {"version": "29.7.0", "dev": True},
            "node_modules/fsevents": {"version": "2.3.3", "devOptional": True},
            "node_modules/shared": {"resolved": "packages/shared", "link": True},
            "packages/shared": {"dependencies": {"zod": "^3"}},
            "packages/shared/node_modules/zod": {"version": "3.22.4"},
        },
    }
    files = {
        "package.json": PACKAGE_JSON,
        "package-lock.json": json.dumps(lock),
        "packages/shared/package.json": '{"name": "shared", "dependencies": {"zod": "^3"}}',
    }

    # `devOptional`: optional for a production package as well as a development one, so kept.
    assert _purls(files) == {
        "pkg:npm/express@4.18.2",
        "pkg:npm/accepts@1.3.8",
        "pkg:npm/fsevents@2.3.3",
        "pkg:npm/zod@3.22.4",
    }
    # zod is a production dependency of the `packages/shared` workspace: direct too.
    assert _direct(files) == {"pkg:npm/express@4.18.2", "pkg:npm/zod@3.22.4"}


def test_package_lock_version_one() -> None:
    lock = {
        "lockfileVersion": 1,
        "dependencies": {
            "express": {"version": "4.18.2", "requires": {"accepts": "~1.3.8"}},
            "accepts": {"version": "1.3.8"},
            "jest": {"version": "29.7.0", "dev": True},
        },
    }
    files = {"package.json": PACKAGE_JSON, "package-lock.json": json.dumps(lock)}

    assert _purls(files) == {"pkg:npm/express@4.18.2", "pkg:npm/accepts@1.3.8"}


YARN_CLASSIC = """\
# yarn lockfile v1


express@^4.18.0:
  version "4.18.2"
  resolved "https://registry.yarnpkg.com/express/-/express-4.18.2.tgz"
  dependencies:
    accepts "~1.3.8"

accepts@~1.3.8:
  version "1.3.8"

jest@^29:
  version "29.7.0"
  dependencies:
    "@jest/core" "^29.7.0"

"@jest/core@^29.7.0":
  version "29.7.0"
"""

YARN_BERRY = """\
__metadata:
  version: 8

"accepts@npm:~1.3.8":
  version: 1.3.8
  resolution: "accepts@npm:1.3.8"

"express@npm:^4.18.0":
  version: 4.18.2
  resolution: "express@npm:4.18.2"
  dependencies:
    accepts: "npm:~1.3.8"

"jest@npm:^29":
  version: 29.7.0
  resolution: "jest@npm:29.7.0"

"my-app@workspace:.":
  version: 0.0.0-use.local
  resolution: "my-app@workspace:."
  linkType: soft
"""


def test_yarn_lockfiles_keep_what_production_reaches() -> None:
    for lock in (YARN_CLASSIC, YARN_BERRY):
        files = {"package.json": PACKAGE_JSON, "yarn.lock": lock}

        assert _purls(files) == {"pkg:npm/express@4.18.2", "pkg:npm/accepts@1.3.8"}
        assert _direct(files) == {"pkg:npm/express@4.18.2"}


PNPM_V9 = """\
lockfileVersion: '9.0'

importers:

  .:
    devDependencies:
      jest:
        specifier: ^29
        version: 29.7.0

  apps/api:
    dependencies:
      '@hono/node-server':
        specifier: ^1
        version: 1.8.2(hono@4.6.1)
      shared:
        specifier: workspace:*
        version: link:../../packages/shared

packages:

  '@hono/node-server@1.8.2':
    resolution: {integrity: sha512-x}
    peerDependencies:
      jest: '*'

snapshots:

  '@hono/node-server@1.8.2(hono@4.6.1)':
    dependencies:
      hono: 4.6.1
      jest: 29.7.0

  hono@4.6.1: {}

  jest@29.7.0:
    dependencies:
      pretty-format: 29.7.0

  pretty-format@29.7.0: {}
"""


def test_pnpm_lockfile_follows_snapshots_from_production_importers() -> None:
    files = {
        "pnpm-lock.yaml": PNPM_V9,
        "apps/api/package.json": json.dumps({"dependencies": {"@hono/node-server": "^1"}}),
    }

    assert _purls(files) == {"pkg:npm/%40hono/node-server@1.8.2", "pkg:npm/hono@4.6.1"}
    assert _direct(files) == {"pkg:npm/%40hono/node-server@1.8.2"}


def test_pnpm_version_five_keys() -> None:
    lock = (
        "lockfileVersion: 5.4\n\nimporters:\n\n  .:\n    dependencies:\n      react-dom:\n"
        "        specifier: ^18\n        version: 18.2.0_react@18.2.0\n\npackages:\n\n"
        "  /react-dom/18.2.0_react@18.2.0:\n    dependencies:\n      scheduler: 0.23.0\n\n"
        "  /scheduler/0.23.0:\n    resolution: {integrity: sha512-x}\n"
    )

    assert _purls({"pnpm-lock.yaml": lock}) >= {"pkg:npm/scheduler@0.23.0"}


def test_bower_and_libman_are_not_lockable() -> None:
    found, _ = inventory(
        {
            "bower.json": (
                b'{"dependencies": {"jquery": "~3.6.0"}, "devDependencies": {"qunit": "2"}}'
            ),
            "libman.json": json.dumps(
                {
                    "defaultProvider": "cdnjs",
                    "libraries": [
                        {"library": "bootstrap@5.3.2"},
                        {"library": "local@1.0.0", "provider": "filesystem"},
                    ],
                }
            ).encode(),
        }
    )

    assert {(item.purl, item.lockable) for item in found} == {
        ("pkg:npm/jquery", False),
        ("pkg:npm/bootstrap@5.3.2", False),
    }


# -- Python -------------------------------------------------------------------------------------


PYPROJECT = """\
[project]
dependencies = ["httpx[http2]>=0.27", "Pydantic_Core>=2"]

[project.optional-dependencies]
docs = ["mkdocs"]

[dependency-groups]
dev = ["pytest"]
"""

UV_LOCK = """\
version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "httpx", extra = ["http2"] }, { name = "pydantic-core" }]

[package.dev-dependencies]
dev = [{ name = "pytest" }]

[[package]]
name = "httpx"
version = "0.27.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "anyio" }]

[package.optional-dependencies]
http2 = [{ name = "h2" }]

[[package]]
name = "h2"
version = "4.1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "anyio"
version = "4.3.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pydantic-core"
version = "2.18.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.1.1"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "pluggy" }]

[[package]]
name = "pluggy"
version = "1.4.0"
source = { registry = "https://pypi.org/simple" }
"""


def test_uv_lock_keeps_production_with_requested_extras() -> None:
    files = {"pyproject.toml": PYPROJECT, "uv.lock": UV_LOCK}

    assert _purls(files) == {
        "pkg:pypi/httpx@0.27.0",
        "pkg:pypi/h2@4.1.0",
        "pkg:pypi/anyio@4.3.0",
        "pkg:pypi/pydantic-core@2.18.0",
    }
    assert _direct(files) == {"pkg:pypi/httpx@0.27.0", "pkg:pypi/pydantic-core@2.18.0"}


def test_poetry_pipenv_pdm_and_pylock() -> None:
    poetry = (
        '[[package]]\nname = "requests"\nversion = "2.31.0"\ngroups = ["main"]\n\n'
        '[package.dependencies]\nidna = ">=2.5"\n\n'
        '[[package]]\nname = "idna"\nversion = "3.6"\ngroups = ["main"]\n\n'
        '[[package]]\nname = "pytest"\nversion = "8.1.1"\ngroups = ["dev"]\n'
    )
    pyproject = '[tool.poetry.dependencies]\npython = "^3.12"\nrequests = "^2.31"\n'
    assert _purls({"pyproject.toml": pyproject, "poetry.lock": poetry}) == {
        "pkg:pypi/requests@2.31.0",
        "pkg:pypi/idna@3.6",
    }
    pipfile_lock = json.dumps(
        {
            "default": {"flask": {"version": "==3.0.2"}},
            "develop": {"black": {"version": "==24.2.0"}},
        }
    )
    pipenv = {
        "Pipfile": '[packages]\nflask = "*"\n[dev-packages]\nblack = "*"\n',
        "Pipfile.lock": pipfile_lock,
    }
    assert _direct(pipenv) == {"pkg:pypi/flask@3.0.2"}
    pdm = (
        '[[package]]\nname = "rich"\nversion = "13.7.0"\ngroups = ["default"]\n'
        'dependencies = ["pygments>=2"]\n\n[[package]]\nname = "pygments"\nversion = "2.17.2"\n'
        'groups = ["default"]\n\n[[package]]\nname = "ruff"\nversion = "0.3.0"\ngroups = ["lint"]\n'
    )
    assert _purls({"pyproject.toml": '[project]\ndependencies = ["rich"]\n', "pdm.lock": pdm}) == {
        "pkg:pypi/rich@13.7.0",
        "pkg:pypi/pygments@2.17.2",
    }
    pylock = '[[packages]]\nname = "attrs"\nversion = "23.2.0"\n'
    assert _direct(
        {"pyproject.toml": '[project]\ndependencies = ["attrs"]\n', "pylock.toml": pylock}
    ) == {"pkg:pypi/attrs@23.2.0"}


def test_requirement_files_count_pins_as_locked() -> None:
    found, _ = inventory(
        {"requirements.txt": b"django==5.0.3\ncelery>=5\n", "requirements-dev.txt": b"pytest\n"}
    )

    assert {(item.purl, item.locked) for item in found} == {
        ("pkg:pypi/django@5.0.3", True),
        ("pkg:pypi/celery", False),
    }


# -- JVM ----------------------------------------------------------------------------------------


def test_gradle_with_a_version_catalog_and_a_lockfile() -> None:
    catalog = (
        '[versions]\nguava = "33.0.0-jre"\n\n[libraries]\n'
        'guava = { module = "com.google.guava:guava", version.ref = "guava" }\n'
        'okhttp-core = "com.squareup.okhttp3:okhttp:4.12.0"\n'
        'junit = { group = "junit", name = "junit", version = "4.13.2" }\n'
        'jackson-databind = "com.fasterxml.jackson.core:jackson-databind:2.16.1"\n'
        'jackson-kotlin = "com.fasterxml.jackson.module:jackson-module-kotlin:2.16.1"\n\n'
        '[bundles]\njackson = ["jackson-databind", "jackson-kotlin"]\n'
    )
    kotlin = (
        "dependencies {\n    implementation(libs.guava)\n    api(libs.okhttp.core)\n"
        "    implementation(libs.bundles.jackson)\n    testImplementation(libs.junit)\n"
        '    implementation(platform("org.springframework:spring-framework-bom:6.1.4"))\n'
        '    implementation(project(":core"))\n'
        '    compileOnly("org.projectlombok:lombok:1.18.30")\n'
        '    runtimeOnly("org.postgresql:postgresql:42.7.2")\n}\n'
    )
    groovy = (
        "dependencies {\n    implementation 'org.slf4j:slf4j-api:2.0.12'\n"
        "    implementation group: 'commons-io', name: 'commons-io', version: '2.15.1'\n"
        '    implementation "org.apache.commons:commons-lang3:$langVersion"\n'
        "    testImplementation 'org.mockito:mockito-core:5.11.0'\n}\n"
    )
    files = {
        "gradle/libs.versions.toml": catalog,
        "app/build.gradle.kts": kotlin,
        "lib/build.gradle": groovy,
    }

    assert _purls(files) == {
        "pkg:maven/com.google.guava/guava@33.0.0-jre",
        "pkg:maven/com.squareup.okhttp3/okhttp@4.12.0",
        "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.16.1",
        "pkg:maven/com.fasterxml.jackson.module/jackson-module-kotlin@2.16.1",
        "pkg:maven/org.postgresql/postgresql@42.7.2",
        "pkg:maven/org.slf4j/slf4j-api@2.0.12",
        "pkg:maven/commons-io/commons-io@2.15.1",
        "pkg:maven/org.apache.commons/commons-lang3",
    }
    lockfile = (
        "# This is a Gradle generated file\n"
        "org.slf4j:slf4j-api:2.0.12=compileClasspath,runtimeClasspath\n"
        "commons-io:commons-io:2.15.1=compileClasspath,runtimeClasspath\n"
        "org.apache.commons:commons-lang3:3.14.0=compileClasspath,runtimeClasspath\n"
        "org.projectlombok:lombok:1.18.30=compileClasspath\n"
        "org.mockito:mockito-core:5.11.0=testCompileClasspath,testRuntimeClasspath\n"
        "org.testcontainers:postgresql:1.19.7=integrationTestRuntimeClasspath\n"
        "empty=annotationProcessor\n"
    )
    locked, _ = inventory({"build.gradle": groovy.encode(), "gradle.lockfile": lockfile.encode()})
    # `compileOnly` (compileClasspath alone) and test classpaths are not production.
    assert {(item.purl, item.locked) for item in locked} == {
        ("pkg:maven/org.slf4j/slf4j-api@2.0.12", True),
        ("pkg:maven/commons-io/commons-io@2.15.1", True),
        ("pkg:maven/org.apache.commons/commons-lang3@3.14.0", True),
    }


def test_maven_ivy_and_sbt() -> None:
    pom = (
        '<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><v>1.2</v></properties>'
        "<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${v}"
        "</version></dependency><dependency><groupId>junit</groupId><artifactId>junit</artifactId>"
        "<scope>test</scope></dependency></dependencies></project>"
    )
    ivy = (
        '<ivy-module version="2.0"><dependencies><dependency org="org.x" name="y" rev="3.1" '
        'conf="compile->default"/>'
        '<dependency org="junit" name="junit" rev="4" conf="test->default"/>'
        "</dependencies></ivy-module>"
    )
    sbt = (
        'scalaVersion := "2.13.12"\nlibraryDependencies ++= Seq(\n'
        '  "org.typelevel" %% "cats-core" % "2.10.0",\n'
        '  "com.lihaoyi" %% "utest" % "0.8.2" % Test,\n'
        '  "org.postgresql" % "postgresql" % "42.7.2"\n)\n'
    )

    assert _purls({"pom.xml": pom, "ivy.xml": ivy, "build.sbt": sbt}) == {
        "pkg:maven/g/a@1.2",
        "pkg:maven/org.x/y@3.1",
        "pkg:maven/org.typelevel/cats-core_2.13@2.10.0",
        "pkg:maven/org.postgresql/postgresql@42.7.2",
    }


# -- Go, Rust, PHP, Ruby, .NET, Swift, Dart, Elixir ----------------------------------------------


def test_go_mod_skips_local_replacements() -> None:
    go_mod = (
        "module example.com/app\n\nrequire (\n\tgithub.com/spf13/cobra v1.8.0\n"
        "\tgolang.org/x/sys v0.15.0 // indirect\n\texample.com/local v0.0.0\n)\n\n"
        "replace example.com/local => ./local\n"
    )
    found, _ = inventory({"go.mod": go_mod.encode()})

    assert {(item.purl, item.direct) for item in found} == {
        ("pkg:golang/github.com/spf13/cobra@v1.8.0", True),
        ("pkg:golang/golang.org/x/sys@v0.15.0", False),
    }


def test_cargo_lock_leaves_out_development_dependencies() -> None:
    toml = (
        '[dependencies]\nserde = "1"\nmember = { path = "../member" }\n\n'
        '[target.\'cfg(unix)\'.dependencies]\nlibc = "0.2"\n\n[dev-dependencies]\ninsta = "1"\n'
    )
    lock = (
        '[[package]]\nname = "app"\nversion = "0.1.0"\n'
        'dependencies = ["serde", "libc", "insta"]\n\n'
        '[[package]]\nname = "serde"\nversion = "1.0.197"\nsource = "registry+https://x"\n'
        'dependencies = ["serde_derive"]\n\n'
        '[[package]]\nname = "serde_derive"\nversion = "1.0.197"\nsource = "registry+https://x"\n\n'
        '[[package]]\nname = "libc"\nversion = "0.2.153"\nsource = "registry+https://x"\n\n'
        '[[package]]\nname = "insta"\nversion = "1.36.1"\nsource = "registry+https://x"\n'
    )

    assert _purls({"Cargo.toml": toml, "Cargo.lock": lock}) == {
        "pkg:cargo/serde@1.0.197",
        "pkg:cargo/serde_derive@1.0.197",
        "pkg:cargo/libc@0.2.153",
    }


def test_composer_lock_with_licenses() -> None:
    lock = json.dumps(
        {
            "packages": [{"name": "monolog/monolog", "version": "3.5.0", "license": ["MIT"]}],
            "packages-dev": [{"name": "phpunit/phpunit", "version": "10.5.0"}],
        }
    )
    found, _ = inventory(
        {
            "composer.json": b'{"require": {"php": ">=8.2", "monolog/monolog": "^3"}}',
            "composer.lock": lock.encode(),
        }
    )

    assert [(item.purl, item.direct, item.license) for item in found] == [
        ("pkg:composer/monolog/monolog@3.5.0", True, "MIT")
    ]


def test_gemfile_groups_decide_what_production_needs() -> None:
    gemfile = (
        "source 'https://rubygems.org'\ngem 'rails', '~> 7.1'\ngem 'pry', group: :development\n"
        "group :development, :test do\n  gem 'rspec-rails'\nend\n"
        "gem 'local', path: 'vendor/local'\n"
    )
    lock = (
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.1.3)\n      rack (>= 2.2.4)\n"
        "    rack (3.0.9)\n    pry (0.14.2)\n    rspec-rails (6.1.1)\n      rspec-core (~> 3.13)\n"
        "    rspec-core (3.13.0)\n    nokogiri (1.16.2-x86_64-linux)\n\n"
        "PLATFORMS\n  x86_64-linux\n\nDEPENDENCIES\n  pry\n  rails (~> 7.1)\n  rspec-rails\n"
    )
    files = {"Gemfile": gemfile, "Gemfile.lock": lock}

    assert _purls(files) == {"pkg:gem/rails@7.1.3", "pkg:gem/rack@3.0.9"}
    assert _direct(files) == {"pkg:gem/rails@7.1.3"}


def test_nuget_lock_leaves_out_build_time_packages() -> None:
    project = (
        '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
        '<PackageReference Include="Serilog" Version="3.1.1" />'
        '<PackageReference Include="StyleCop.Analyzers" Version="1.1.118" PrivateAssets="all" />'
        "</ItemGroup></Project>"
    )
    lock = json.dumps(
        {
            "version": 1,
            "dependencies": {
                "net8.0": {
                    "Serilog": {
                        "type": "Direct",
                        "resolved": "3.1.1",
                        "dependencies": {"System.Memory": "4.5.5"},
                    },
                    "StyleCop.Analyzers": {
                        "type": "Direct",
                        "resolved": "1.1.118",
                        "dependencies": {"StyleCop.Analyzers.Unstable": "1.2.0.556"},
                    },
                    "System.Memory": {"type": "Transitive", "resolved": "4.5.5"},
                    "StyleCop.Analyzers.Unstable": {"type": "Transitive", "resolved": "1.2.0.556"},
                }
            },
        }
    )

    assert _purls({"src/App/App.csproj": project, "src/App/packages.lock.json": lock}) == {
        "pkg:nuget/Serilog@3.1.1",
        "pkg:nuget/System.Memory@4.5.5",
    }


def test_swift_dart_and_elixir() -> None:
    swift = (
        "dependencies: [\n"
        '    .package(url: "https://github.com/apple/swift-nio.git", from: "2.62.0"),\n'
        '    .package(path: "../Local"),\n]\n'
    )
    resolved = json.dumps(
        {
            "pins": [
                {
                    "identity": "swift-nio",
                    "location": "https://github.com/apple/swift-nio.git",
                    "state": {"version": "2.63.0"},
                },
                {
                    "identity": "swift-atomics",
                    "location": "https://github.com/apple/swift-atomics.git",
                    "state": {"version": "1.2.0"},
                },
            ],
            "version": 2,
        }
    )
    assert _direct({"Package.swift": swift, "Package.resolved": resolved}) == {
        "pkg:swift/github.com/apple/swift-nio@2.63.0"
    }
    pubspec = (
        "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n  http: ^1.2.0\n"
        "  local:\n    path: ../local\ndev_dependencies:\n  test: ^1.25.0\n"
    )
    pub_lock = (
        'packages:\n  http:\n    dependency: "direct main"\n    description:\n      name: http\n'
        '    source: hosted\n    version: "1.2.1"\n  meta:\n    dependency: transitive\n'
        '    source: hosted\n    version: "1.11.0"\n  test:\n    dependency: "direct dev"\n'
        '    source: hosted\n    version: "1.25.2"\nsdks:\n  dart: ">=3.0.0 <4.0.0"\n'
    )
    assert _purls({"pubspec.yaml": pubspec, "pubspec.lock": pub_lock}) == {
        "pkg:pub/http@1.2.1",
        "pkg:pub/meta@1.11.0",
    }
    mix = (
        'defmodule App.MixProject do\n  defp deps do\n    [\n      {:phoenix, "~> 1.7.11"},\n'
        '      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},\n'
        '      {:local, path: "../local"}\n    ]\n  end\nend\n'
    )
    mix_lock = (
        '%{\n  "credo": {:hex, :credo, "1.7.5", "x", [:mix], [], "hexpm", "y"},\n'
        '  "phoenix": {:hex, :phoenix, "1.7.11", "x", [:mix], [{:plug, "~> 1.14", [hex: :plug, '
        'repo: "hexpm", optional: false]}], "hexpm", "y"},\n'
        '  "plug": {:hex, :plug, "1.15.3", "x", [:mix], [], "hexpm", "y"},\n}\n'
    )
    assert _purls({"mix.exs": mix, "mix.lock": mix_lock}) == {
        "pkg:hex/phoenix@1.7.11",
        "pkg:hex/plug@1.15.3",
    }


def test_unreadable_files_become_notes() -> None:
    found, notes = inventory({"package-lock.json": b"{not json", "Cargo.toml": b"[dependencies\n"})

    assert found == []
    assert notes == [
        "skipped Cargo.toml: TOMLDecodeError",
        "skipped package-lock.json: JSONDecodeError",
    ]
