"""Dependency extraction and resolution per language (SPEC §8, §9.2.1).

The graph under-reports and never over-reports: every case below either resolves to exactly one
module or creates no edge.
"""

from __future__ import annotations

import pytest

from spokeshave.config import ConfigError
from spokeshave.dependencies import DependencyGraph, SourceModule, build_graph

_LANGUAGES = {
    "py": "python",
    "ts": "typescript",
    "tsx": "typescript",
    "js": "javascript",
    "mjs": "javascript",
    "java": "java",
    "go": "go",
    "rb": "ruby",
}


def _graph(
    files: dict[str, str], configs: dict[str, str] | None = None, **options: object
) -> DependencyGraph:
    modules = [
        SourceModule(path, _LANGUAGES[path.rsplit(".", 1)[1]], text) for path, text in files.items()
    ]
    encoded = {path: text.encode() for path, text in (configs or {}).items()}
    return build_graph(modules, encoded, **options)  # type: ignore[arg-type]


def _edges(graph: DependencyGraph) -> dict[tuple[str, str], int]:
    return {(edge.source, edge.target): edge.weight for edge in graph.edges.values()}


def _lines(graph: DependencyGraph, source: str, target: str) -> set[tuple[int, int]]:
    return next(
        edge.lines
        for edge in graph.edges.values()
        if (edge.source, edge.target) == (source, target)
    )


# -- Python ------------------------------------------------------------------------------------


def test_python_follows_package_re_exports_to_the_defining_module() -> None:
    graph = _graph(
        {
            "src/app/__init__.py": "from .models import User\n",
            "src/app/models.py": "class User:\n    pass\n",
            "src/app/service.py": "from app import User\n\ndef run():\n    return User()\n",
        }
    )
    assert _edges(graph) == {("src/app/service.py", "src/app/models.py"): 1}
    assert _lines(graph, "src/app/service.py", "src/app/models.py") == {(4, 1)}


def test_python_module_aliases_relative_imports_and_dotted_imports() -> None:
    graph = _graph(
        {
            "pkg/__init__.py": "",
            "pkg/util.py": "def helper():\n    pass\n\nLIMIT = 3\n",
            "pkg/a.py": "import pkg.util as u\n\nu.helper()\nu.LIMIT\n",
            "pkg/b.py": "from . import util\nfrom .util import helper\n\nutil.helper()\nhelper()\n",
            "pkg/c.py": "import pkg.util\n\npkg.util.helper()\n",
        }
    )
    assert _edges(graph) == {
        ("pkg/a.py", "pkg/util.py"): 2,
        ("pkg/b.py", "pkg/util.py"): 2,
        ("pkg/c.py", "pkg/util.py"): 1,
    }
    assert _lines(graph, "pkg/a.py", "pkg/util.py") == {(3, 1), (4, 4)}


def test_python_an_import_without_a_use_creates_no_edge() -> None:
    graph = _graph({"a.py": "import b\n", "b.py": "X = 1\n"})
    assert _edges(graph) == {}


def test_python_star_imports_resolve_public_names() -> None:
    graph = _graph(
        {
            "m/__init__.py": "",
            "m/names.py": "def public():\n    pass\n\ndef _private():\n    pass\n",
            "m/user.py": "from m.names import *\n\npublic()\n_private()\nunknown()\n",
        }
    )
    assert _lines(graph, "m/user.py", "m/names.py") == {(3, 1)}


def test_python_ambiguous_module_names_create_no_edge() -> None:
    graph = _graph(
        {
            "one/tools.py": "def f():\n    pass\n",
            "two/tools.py": "def f():\n    pass\n",
            "lib/user.py": "import tools\n\ntools.f()\n",
            "lib/__init__.py": "",
        },
        source_roots=("one", "two"),
    )
    assert _edges(graph) == {}


def test_python_scripts_import_their_siblings() -> None:
    graph = _graph(
        {
            "scripts/run.py": "import helpers\n\nhelpers.go()\n",
            "scripts/helpers.py": "def go(): ...\n",
        }
    )
    assert _edges(graph) == {("scripts/run.py", "scripts/helpers.py"): 1}


def test_python_external_packages_exclude_the_standard_library() -> None:
    graph = _graph(
        {"a.py": "import os\nimport requests\nfrom yaml import safe_load\nimport b\n", "b.py": ""}
    )
    assert graph.external["a.py"] == {"requests", "yaml"}


# -- JavaScript and TypeScript -----------------------------------------------------------------


def test_typescript_barrels_defaults_and_namespaces() -> None:
    graph = _graph(
        {
            "src/index.ts": (
                "export * from './util';\nexport { default as Button } from './Button';\n"
            ),
            "src/util.ts": (
                "export function fmt(x: number) { return x; }\nexport const LIMIT = 3;\n"
            ),
            "src/Button.tsx": "export default function Button() { return null; }\n",
            "src/app.tsx": (
                "import { fmt, Button } from './index';\n"
                "import * as u from './util';\n"
                "export const App = () => <Button>{fmt(u.LIMIT)}</Button>;\n"
            ),
        }
    )
    assert _edges(graph) == {
        ("src/app.tsx", "src/util.ts"): 1,
        ("src/app.tsx", "src/Button.tsx"): 1,
    }
    assert _lines(graph, "src/app.tsx", "src/util.ts") == {(3, 1), (3, 2)}


def test_typescript_path_aliases_from_tsconfig_with_comments() -> None:
    graph = _graph(
        {
            "web/src/lib/date.ts": "export const today = () => 1;\n",
            "web/src/page.ts": "import { today } from '@/lib/date';\ntoday();\n",
        },
        {
            "web/tsconfig.json": (
                '{\n  // aliases\n  "compilerOptions": {"baseUrl": ".",\n'
                '    "paths": {"@/*": ["src/*"],},},\n}'
            )
        },
    )
    assert _edges(graph) == {("web/src/page.ts", "web/src/lib/date.ts"): 1}


def test_typescript_js_extensions_map_to_typescript_sources() -> None:
    graph = _graph(
        {
            "src/a.ts": "import { b } from './b.js';\nb();\n",
            "src/b.ts": "export function b() {}\n",
        }
    )
    assert _edges(graph) == {("src/a.ts", "src/b.ts"): 1}


def test_workspace_packages_resolve_to_their_sources() -> None:
    graph = _graph(
        {
            "packages/core/src/index.ts": "export class Engine {}\n",
            "apps/web/main.ts": "import { Engine } from '@acme/core';\nnew Engine();\n",
        },
        {"packages/core/package.json": '{"name": "@acme/core", "main": "dist/index.js"}'},
    )
    assert _edges(graph) == {("apps/web/main.ts", "packages/core/src/index.ts"): 1}


def test_commonjs_require_and_exports() -> None:
    graph = _graph(
        {
            "lib/math.js": "exports.add = (a, b) => a + b;\nmodule.exports.sub = 1;\n",
            "lib/main.js": (
                "const math = require('./math');\nconst { add } = require('./math');\n"
                "math.sub;\nadd(1, 2);\n"
            ),
        }
    )
    assert _lines(graph, "lib/main.js", "lib/math.js") == {(3, 2), (4, 1)}


def test_javascript_external_packages_by_name() -> None:
    graph = _graph(
        {
            "a.mjs": (
                "import x from 'react';\nimport y from '@scope/pkg/sub';\n"
                "import z from 'node:fs';\n"
            )
        }
    )
    assert graph.external["a.mjs"] == {"react", "@scope/pkg"}


# -- Java --------------------------------------------------------------------------------------


def test_java_imports_same_package_and_static_members() -> None:
    graph = _graph(
        {
            "src/com/acme/util/Strings.java": (
                "package com.acme.util;\npublic class Strings {\n"
                "  public static String trim(String s) { return s; }\n}\n"
            ),
            "src/com/acme/app/Helper.java": "package com.acme.app;\nclass Helper {}\n",
            "src/com/acme/app/Main.java": (
                "package com.acme.app;\n"
                "import com.acme.util.Strings;\n"
                "import static com.acme.util.Strings.trim;\n"
                "public class Main<T> {\n"
                '  void run(T value) { Strings.trim("x"); trim("y"); new Helper(); }\n'
                "}\n"
            ),
        }
    )
    assert _edges(graph) == {
        ("src/com/acme/app/Main.java", "src/com/acme/util/Strings.java"): 1,
        ("src/com/acme/app/Main.java", "src/com/acme/app/Helper.java"): 1,
    }
    assert _lines(graph, "src/com/acme/app/Main.java", "src/com/acme/util/Strings.java") == {
        (5, 2),
        (5, 3),
    }


def test_java_on_demand_imports_must_be_unambiguous() -> None:
    graph = _graph(
        {
            "a/Item.java": "package a;\npublic class Item {}\n",
            "b/Item.java": "package b;\npublic class Item {}\n",
            "c/Order.java": "package c;\npublic class Order {}\n",
            "d/Use.java": (
                "package d;\nimport a.*;\nimport b.*;\nimport c.*;\n"
                "class Use { Item i; Order o; }\n"
            ),
        }
    )
    assert _edges(graph) == {("d/Use.java", "c/Order.java"): 1}


# -- Go ----------------------------------------------------------------------------------------


GO_MOD = {"go.mod": "module example.com/shop\n\ngo 1.22\n"}


def test_go_package_selectors_and_same_package_calls() -> None:
    graph = _graph(
        {
            "util/util.go": (
                "package util\n\nfunc Max(a, b int) int { return a }\n\ntype Cfg struct{}\n"
            ),
            "main.go": (
                'package main\n\nimport (\n\t"fmt"\n\tu "example.com/shop/util"\n)\n\n'
                "func main() {\n\tvar c u.Cfg\n\tfmt.Println(u.Max(1, 2), c)\n\thelper()\n}\n"
            ),
            "helper.go": "package main\n\nfunc helper() {}\n",
        },
        GO_MOD,
    )
    assert _edges(graph) == {
        ("main.go", "util/util.go"): 2,
        ("main.go", "helper.go"): 1,
    }


def test_go_declarations_in_several_files_create_no_edge() -> None:
    graph = _graph(
        {
            "os_linux.go": "package main\n\nfunc open() {}\n",
            "os_darwin.go": "package main\n\nfunc open() {}\n",
            "main.go": "package main\n\nfunc main() { open() }\n",
        },
        GO_MOD,
    )
    assert _edges(graph) == {}


def test_go_external_modules() -> None:
    graph = _graph(
        {"main.go": 'package main\n\nimport "github.com/spf13/cobra/doc"\nimport "net/http"\n'},
        GO_MOD,
    )
    assert graph.external["main.go"] == {"github.com/spf13/cobra"}


# -- graph -------------------------------------------------------------------------------------


def test_languages_without_a_resolver_are_partial() -> None:
    graph = _graph({"a.rb": "require 'b'\n", "b.py": ""})
    assert graph.partial == {"a.rb": "ruby"}
    assert set(graph.modules) == {"b.py"}


def test_manual_corrections_are_applied_last() -> None:
    files = {
        "a.py": "import b\n\nb.x()\n",
        "b.py": "def x(): ...\n",
        "c.py": "",
    }
    graph = _graph(
        files,
        add=[{"source": "c.py", "target": "a.py", "count": 3}],
        remove=[{"source": "a.py", "target": "b.py"}],
    )
    assert _edges(graph) == {("c.py", "a.py"): 3}
    assert next(iter(graph.edges.values())).manual


@pytest.mark.parametrize(
    "entry",
    [
        {"source": "a.py"},
        {"source": "a.py", "target": "b.py", "count": 0},
        {"source": "a.py", "target": "missing.py"},
        {"source": "a.py", "target": "b.py", "type": "DATA_ACCESS"},
    ],
)
def test_invalid_manual_dependencies_are_configuration_errors(entry: dict[str, object]) -> None:
    with pytest.raises(ConfigError):
        _graph({"a.py": "", "b.py": ""}, add=[entry])


def test_fan_in_counts_referencing_statements() -> None:
    graph = _graph(
        {
            "core.py": "def f(): ...\ndef g(): ...\n",
            "a.py": "import core\n\ncore.f(); core.g()\ncore.f()\n",
            "b.py": "from core import f\n\nf()\n",
        }
    )
    assert graph.fan_in() == {"core.py": 3, "a.py": 0, "b.py": 0}
