"""Dependency extraction and resolution per language (SPEC §8, §9.2.1).

The graph under-reports and never over-reports: every case below either resolves to exactly one
module or creates no edge.
"""

from __future__ import annotations

import json

import pytest

from conftest import GitRepo
from spokeshave.cli import main
from spokeshave.config import ConfigError
from spokeshave.dependencies import DependencyGraph, SourceModule, build_graph

_LANGUAGES = {
    "py": "python",
    "ts": "typescript",
    "tsx": "typescript",
    "js": "javascript",
    "mjs": "javascript",
    "java": "java",
    "kt": "kotlin",
    "cs": "csharp",
    "rs": "rust",
    "php": "php",
    "go": "go",
    "rb": "ruby",
    "swift": "swift",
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
    graph = _graph({"a.swift": "import Foundation\n", "b.py": ""})
    assert graph.partial == {"a.swift": "swift"}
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


# -- review regressions: never over-report, resolve like the language does -------------------


def test_python_names_bound_in_the_file_shadow_imports() -> None:
    graph = _graph(
        {
            "pkg/__init__.py": "",
            "pkg/config.py": "VALUE = 1\n",
            "pkg/models.py": "class User:\n    pass\n",
            "pkg/service.py": (
                "from pkg import config\nfrom pkg.models import User\n\n"
                "def load(User):\n    return User.name\n\n"
                "def build():\n    config = {}\n    return config\n"
            ),
        }
    )
    assert _edges(graph) == {}


def test_python_loose_scripts_do_not_capture_library_imports() -> None:
    graph = _graph(
        {
            "src/app/__init__.py": "",
            "src/app/core.py": (
                "import secrets\nimport requests\n\nsecrets.token_hex()\nrequests.get('x')\n"
            ),
            "scripts/secrets.py": "def token_hex(): ...\n",
            "examples/requests.py": "def get(url): ...\n",
        }
    )
    assert _edges(graph) == {}
    assert graph.external["src/app/core.py"] == {"requests"}


def test_python_star_imports_respect_all() -> None:
    graph = _graph(
        {
            "pkg/__init__.py": "from .a import *\n",
            "pkg/a.py": "__all__ = ['public']\n\ndef public(): ...\n\ndef hidden(): ...\n",
            "pkg/b.py": "from pkg import public\nfrom pkg import hidden\n\npublic()\nhidden()\n",
        }
    )
    assert _lines(graph, "pkg/b.py", "pkg/a.py") == {(4, 3)}


def test_typescript_parameters_locals_and_catch_variables_shadow_imports() -> None:
    graph = _graph(
        {
            "src/config.ts": (
                "export const config = 1;\nexport class User {}\nexport function helper() {}\n"
            ),
            "src/a.ts": (
                "import { config, User, helper } from './config';\n"
                "function f(config: number, User?: string) { return config; }\n"
                "const g = (helper) => helper;\n"
                "function k() { const config = 2; return config; }\n"
                "try {} catch (User) { User; }\n"
                "const { a: b } = require('./config');\n"
            ),
        }
    )
    assert _edges(graph) == {}


def test_typescript_inherited_paths_and_longest_prefix() -> None:
    graph = _graph(
        {
            "packages/lib/src/index.ts": "export const lib = 1;\n",
            "packages/app/src/main.ts": "import { lib } from '@org/lib';\nlib;\n",
            "src/components/Button.ts": "export const Button = 1;\n",
            "src/ui/components/Button.ts": "export const Button = 2;\n",
            "src/main.ts": "import { Button } from '@/components/Button';\nButton;\n",
        },
        {
            "tsconfig.base.json": (
                '{"compilerOptions": {"paths": {"@org/lib": ["packages/lib/src/index.ts"]}}}'
            ),
            "packages/app/tsconfig.json": '{"extends": "../../tsconfig.base.json"}',
            "tsconfig.json": (
                '\N{ZERO WIDTH NO-BREAK SPACE}{"compilerOptions": {"paths": {"@/*": ["src/*"], '
                '"@/components/*": ["src/ui/components/*"]}}}'
            ),
        },
    )
    assert ("packages/app/src/main.ts", "packages/lib/src/index.ts") in _edges(graph)
    assert ("src/main.ts", "src/ui/components/Button.ts") in _edges(graph)


def test_typescript_default_export_of_an_import_is_a_re_export() -> None:
    graph = _graph(
        {
            "src/x.ts": "export default class X {}\n",
            "src/facade.ts": "import X from './x';\nexport default X;\n",
            "src/main.ts": "import X from './facade';\nnew X();\n",
        }
    )
    assert _edges(graph) == {("src/main.ts", "src/x.ts"): 1}


def test_ambiguous_workspace_names_resolve_to_nothing_and_are_not_external() -> None:
    graph = _graph(
        {
            "packages/a/src/index.ts": "export const a = 1;\n",
            "templates/a/src/index.ts": "export const a = 2;\n",
            "app/main.ts": "import { a } from '@org/a';\na;\n",
        },
        {
            "packages/a/package.json": '{"name": "@org/a"}',
            "templates/a/package.json": '{"name": "@org/a"}',
        },
    )
    assert _edges(graph) == {}
    assert not graph.external.get("app/main.ts")


def test_java_higher_precedence_names_block_lower_ones() -> None:
    graph = _graph(
        {
            "src/com/acme/model/Entity.java": "package com.acme.model;\npublic class Entity {}\n",
            "src/com/acme/model/Order.java": (
                "package com.acme.model;\nimport javax.persistence.Entity;\n"
                "@Entity\nclass Order {}\n"
            ),
            "src/com/acme/ui/Timer.java": "package com.acme.ui;\npublic class Timer {}\n",
            "src/com/acme/app/Main.java": (
                "package com.acme.app;\nimport com.acme.ui.*;\nimport javax.swing.Timer;\n"
                "class Main { Timer t = new Timer(); }\n"
            ),
        }
    )
    assert _edges(graph) == {}


def test_java_locals_shadow_static_imports() -> None:
    graph = _graph(
        {
            "src/com/x/Util.java": (
                "package com.x;\npublic class Util {\n  public static int MAX = 1;\n}\n"
            ),
            "src/com/y/A.java": (
                "package com.y;\nimport static com.x.Util.MAX;\n"
                "class A { int f(int MAX) { return MAX; } }\n"
            ),
        }
    )
    assert _edges(graph) == {}


def test_go_selectors_on_plain_imports_and_local_shadowing() -> None:
    graph = _graph(
        {
            "util/util.go": "package util\n\nfunc Do() {}\n\ntype Thing struct{}\n",
            "main.go": (
                'package main\n\nimport "example.com/shop/util"\n\n'
                "func main() {\n\tutil.Do()\n\tvar t util.Thing\n\t_ = t\n"
                "\thelper := func() {}\n\thelper()\n}\n"
            ),
            "helper.go": "package main\n\nfunc helper() {}\n",
        },
        {
            "go.mod": (
                "\N{ZERO WIDTH NO-BREAK SPACE}module example.com/shop\n\ngo 1.22\n"
                "require google.golang.org/grpc v1.60.0\n"
            )
        },
    )
    assert _edges(graph) == {("main.go", "util/util.go"): 2}


def test_go_external_modules_come_from_go_mod() -> None:
    graph = _graph(
        {"main.go": 'package main\n\nimport "google.golang.org/grpc/codes"\n'},
        {"go.mod": "module example.com/shop\n\nrequire (\n\tgoogle.golang.org/grpc v1.60.0\n)\n"},
    )
    assert graph.external["main.go"] == {"google.golang.org/grpc"}


def test_re_export_cycles_terminate() -> None:
    files = {f"pkg/m{index}.py": f"from pkg.m{(index + 1) % 6} import *\n" for index in range(6)}
    files["pkg/__init__.py"] = ""
    files["pkg/user.py"] = "from pkg.m0 import missing\n" + "missing()\n" * 50
    graph = _graph(files)
    assert ("pkg/user.py", "pkg/m0.py") in _edges(graph)


# -- Kotlin ------------------------------------------------------------------------------------


def test_kotlin_imports_aliases_functions_and_same_package_declarations() -> None:
    graph = _graph(
        {
            "src/core/Service.kt": (
                "package com.acme.core\n\nclass Service {\n    fun run() = 1\n}\n\n"
                "fun helper(x: Int): Int = x\n"
            ),
            "src/app/Model.kt": "package com.acme.app\n\ndata class Model(val id: Int)\n",
            "src/app/Util.kt": 'package com.acme.app\n\nfun format(m: Model): String = ""\n',
            "src/app/Main.kt": (
                "package com.acme.app\n\n"
                "import com.acme.core.Service as Engine\n"
                "import com.acme.core.helper\n\n"
                "class Main(private val engine: Engine) {\n"
                "    fun go(): String {\n"
                "        helper(2)\n"
                "        return format(Model(1))\n"
                "    }\n"
                "}\n"
            ),
        }
    )

    assert _edges(graph) == {
        ("src/app/Main.kt", "src/core/Service.kt"): 2,
        ("src/app/Main.kt", "src/app/Util.kt"): 1,
        ("src/app/Main.kt", "src/app/Model.kt"): 1,
        ("src/app/Util.kt", "src/app/Model.kt"): 1,
    }
    assert _lines(graph, "src/app/Main.kt", "src/core/Service.kt") == {(6, 3), (8, 7)}


def test_kotlin_star_imports_and_java_interop() -> None:
    graph = _graph(
        {
            "src/legacy/Repo.java": "package com.acme.legacy;\npublic class Repo {}\n",
            "src/legacy/Cache.kt": "package com.acme.legacy\n\nobject Cache\n",
            "src/web/Handler.kt": (
                "package com.acme.web\n\nimport com.acme.legacy.*\n\n"
                "fun handle(repo: Repo) = Cache.toString()\n"
            ),
            "src/web/Old.java": (
                "package com.acme.web;\nimport com.acme.legacy.Cache;\n"
                "class Old { Object c = Cache.INSTANCE; }\n"
            ),
        }
    )

    assert _edges(graph) == {
        ("src/web/Handler.kt", "src/legacy/Repo.java"): 1,
        ("src/web/Handler.kt", "src/legacy/Cache.kt"): 1,
        ("src/web/Old.java", "src/legacy/Cache.kt"): 1,
    }


def test_kotlin_shadowing_locals_and_external_packages() -> None:
    graph = _graph(
        {
            "src/a/Thing.kt": "package com.acme.a\n\nclass Thing\n\nfun build() = Thing()\n",
            "src/b/User.kt": (
                "package com.acme.b\n\n"
                "import com.acme.a.Thing\n"
                "import com.acme.a.build\n"
                "import kotlinx.coroutines.launch\n"
                "import kotlin.math.max\n"
                "import org.slf4j.LoggerFactory\n\n"
                "class Box<Thing>(val t: Thing) {\n"
                "    fun make(build: () -> Int) = build()\n"
                "}\n"
            ),
        }
    )

    assert _edges(graph) == {}  # the type parameter and the parameter shadow both imports
    assert graph.external["src/b/User.kt"] == {"kotlinx.coroutines", "org.slf4j"}
    assert "src/b/User.kt" in graph.modules


# -- C# ----------------------------------------------------------------------------------------


def test_csharp_namespaces_usings_aliases_and_statics() -> None:
    graph = _graph(
        {
            "src/Core/Service.cs": "namespace Acme.Core;\n\npublic class Service { }\n",
            "src/Data/Repository.cs": (
                "namespace Acme.Data\n{\n    public class Repository { }\n}\n"
            ),
            "src/Util/Strings.cs": (
                "namespace Acme.Util;\n\npublic static class Strings\n{\n"
                "    public static string Trim(string s) => s;\n}\n"
            ),
            "src/App/Model.cs": "namespace Acme.App;\n\npublic record Model(int Id);\n",
            "src/Common.cs": "namespace Acme;\n\npublic class Shared { }\n",
            "src/App/Controller.cs": (
                "using Acme.Core;\n"
                "using Repo = Acme.Data.Repository;\n"
                "using static Acme.Util.Strings;\n\n"
                "namespace Acme.App;\n\n"
                "public class Controller\n{\n"
                "    private readonly Service _service;\n"
                "    public Model Run(Repo repo)\n    {\n"
                '        Trim("a");\n'
                "        return new Model(1);\n"
                "    }\n"
                "    public Shared Common { get; }\n"
                "}\n"
            ),
        }
    )

    assert _edges(graph) == {
        ("src/App/Controller.cs", "src/Core/Service.cs"): 1,
        ("src/App/Controller.cs", "src/Data/Repository.cs"): 1,
        ("src/App/Controller.cs", "src/Util/Strings.cs"): 1,
        ("src/App/Controller.cs", "src/App/Model.cs"): 2,
        ("src/App/Controller.cs", "src/Common.cs"): 1,
    }
    assert _lines(graph, "src/App/Controller.cs", "src/Util/Strings.cs") == {(12, 5)}


def test_csharp_global_usings_partial_types_and_shadowing() -> None:
    graph = _graph(
        {
            "src/GlobalUsings.cs": "global using Acme.Domain;\n",
            "src/Domain/Order.cs": "namespace Acme.Domain;\n\npublic partial class Order { }\n",
            "src/Domain/Order.Rules.cs": (
                "namespace Acme.Domain;\n\npublic partial class Order { }\n"
            ),
            "src/Domain/Invoice.cs": "namespace Acme.Domain;\n\npublic class Invoice { }\n",
            "src/Web/Handler.cs": (
                "namespace Acme.Web;\n\n"
                "public class Handler<Invoice>\n{\n"
                "    public Order Get() => null;\n"
                "    public void Use(Invoice value) { }\n"
                "}\n"
            ),
        }
    )

    # Order is declared in two files (partial): ambiguous. Invoice is the type parameter.
    assert _edges(graph) == {}


def test_csharp_own_members_shadow_types_and_externals() -> None:
    graph = _graph(
        {
            "src/Status.cs": "namespace Acme;\n\npublic enum Status { Ok }\n",
            "src/Job.cs": (
                "using System.Text;\n"
                "using Microsoft.Extensions.Logging;\n"
                "using Newtonsoft.Json;\n\n"
                "namespace Acme;\n\n"
                "public class Job\n{\n"
                "    public int Status { get; set; }\n"
                "    public bool Done() => Status.Equals(1);\n"
                "}\n"
            ),
        }
    )

    assert _edges(graph) == {}  # `Status` is the class's own property here
    assert graph.external["src/Job.cs"] == {"Microsoft.Extensions", "Newtonsoft.Json"}


# -- Rust --------------------------------------------------------------------------------------

_CARGO = '[package]\nname = "{name}"\nversion = "0.1.0"\n'


def test_rust_modules_use_declarations_and_paths() -> None:
    graph = _graph(
        {
            "src/lib.rs": "pub mod model;\npub mod db;\npub mod service;\n",
            "src/model.rs": "pub struct User;\npub struct Order;\n",
            "src/db/mod.rs": "pub fn connect() {}\n",
            "src/service.rs": (
                "use crate::model::{User, Order as O};\n"
                "use serde::Deserialize;\n"
                "use std::fmt;\n\n"
                "pub fn run() -> User {\n"
                "    crate::db::connect();\n"
                "    let _o = O;\n"
                "    User\n"
                "}\n"
            ),
        },
        {"Cargo.toml": _CARGO.format(name="shop")},
    )

    assert _edges(graph) == {
        ("src/service.rs", "src/model.rs"): 3,  # the return type, `O` and `User` as values
        ("src/service.rs", "src/db/mod.rs"): 1,
    }
    assert graph.external["src/service.rs"] == {"serde"}


def test_rust_workspace_crates_re_exports_super_and_globs() -> None:
    graph = _graph(
        {
            "core/src/lib.rs": "mod thing;\npub use crate::thing::Thing;\n",
            "core/src/thing.rs": "pub struct Thing;\n",
            "app/src/main.rs": "mod boot;\nmod handlers;\n\nfn main() { handlers::serve(); }\n",
            "app/src/handlers/mod.rs": (
                "mod util;\nuse acme_core::Thing;\nuse self::util::*;\n\n"
                "pub fn serve() -> Thing { helper(); Thing }\n"
            ),
            "app/src/handlers/util.rs": "pub fn helper() { super::super::boot(); }\n",
            "app/src/boot.rs": "pub fn boot() {}\n",
        },
        {
            "core/Cargo.toml": _CARGO.format(name="acme-core"),
            "app/Cargo.toml": _CARGO.format(name="app"),
        },
    )

    assert _edges(graph) == {
        ("app/src/main.rs", "app/src/handlers/mod.rs"): 1,
        ("app/src/handlers/mod.rs", "core/src/thing.rs"): 1,  # through the `pub use` re-export
        ("app/src/handlers/mod.rs", "app/src/handlers/util.rs"): 1,  # through the glob
        ("app/src/handlers/util.rs", "app/src/boot.rs"): 1,  # `super::super::boot()`
    }


def test_rust_local_bindings_shadow_imported_functions() -> None:
    graph = _graph(
        {
            "src/lib.rs": "pub mod a;\npub mod b;\n",
            "src/a.rs": "pub fn go() {}\n",
            "src/b.rs": ("use crate::a::go;\n\npub fn run() {\n    let go = || 1;\n    go();\n}\n"),
        },
        {"Cargo.toml": _CARGO.format(name="x")},
    )

    assert _edges(graph) == {}


def test_rust_crate_names_come_from_the_repository(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    """The analysis hands `Cargo.toml` to the resolver, so workspace crates resolve."""
    repo = git_repo(
        {
            "core/Cargo.toml": _CARGO.format(name="acme-core"),
            "core/src/lib.rs": "pub struct Thing;\n",
            "app/Cargo.toml": _CARGO.format(name="app"),
            "app/src/main.rs": "use acme_core::Thing;\n\nfn main() { let _t = Thing; }\n",
        }
    )

    assert main(["-C", str(repo), "architecture", "graph", "--format", "json"]) == 0
    edges = json.loads(capsys.readouterr().out)["edges"]

    assert [(edge["source"], edge["target"]) for edge in edges] == [
        ("app/src/main.rs", "core/src/lib.rs")
    ]


# -- PHP ---------------------------------------------------------------------------------------


def test_php_namespaces_imports_aliases_and_functions() -> None:
    graph = _graph(
        {
            "src/Models/User.php": "<?php\nnamespace App\\Models;\n\nclass User {}\n",
            "src/Models/Post.php": "<?php\nnamespace App\\Models;\n\nfinal class Post {}\n",
            "src/Support/helpers.php": (
                "<?php\nnamespace App\\Support;\n\nfunction fmt($x) { return $x; }\n"
            ),
            "src/Http/Base.php": "<?php\nnamespace App\\Http;\n\nabstract class Base {}\n",
            "src/Http/Controller.php": (
                "<?php\n"
                "namespace App\\Http;\n\n"
                "use App\\Models\\{User, Post as P};\n"
                "use function App\\Support\\fmt;\n"
                "use Illuminate\\Support\\Collection;\n\n"
                "class Controller extends Base\n{\n"
                "    public function show(): User\n    {\n"
                "        fmt(new P());\n"
                "        return \\App\\Models\\User::first();\n"
                "    }\n"
                "}\n"
            ),
        }
    )

    assert _edges(graph) == {
        ("src/Http/Controller.php", "src/Http/Base.php"): 1,
        ("src/Http/Controller.php", "src/Models/User.php"): 2,
        ("src/Http/Controller.php", "src/Models/Post.php"): 1,
        ("src/Http/Controller.php", "src/Support/helpers.php"): 1,
    }
    assert graph.external["src/Http/Controller.php"] == {"Illuminate\\Support"}


def test_php_unqualified_names_stay_in_their_namespace() -> None:
    graph = _graph(
        {
            "src/A/Thing.php": "<?php\nnamespace A;\n\nclass Thing {}\n",
            "src/B/Thing.php": "<?php\nnamespace B;\n\nclass Thing {}\n",
            "src/B/Use.php": (
                "<?php\nnamespace B;\n\nfunction make() { return new Thing(); }\n"
                "function other() { return strlen('x'); }\n"
            ),
            "src/Dup1.php": "<?php\nnamespace C;\n\nclass Twice {}\n",
            "src/Dup2.php": "<?php\nnamespace C;\n\nclass Twice {}\n",
            "src/C/User.php": "<?php\nnamespace C;\n\nfunction f() { return new twice(); }\n",
        }
    )

    # `Thing` in namespace B is B\Thing; `Twice` is declared twice (case-insensitively matched).
    assert _edges(graph) == {("src/B/Use.php", "src/B/Thing.php"): 1}


# -- Ruby --------------------------------------------------------------------------------------


def test_ruby_constants_resolve_through_their_lexical_scopes() -> None:
    graph = _graph(
        {
            "app/models/order.rb": "class Order < ApplicationRecord\nend\n",
            "app/models/application_record.rb": "class ApplicationRecord\nend\n",
            "app/models/user.rb": "class User\nend\n",
            "app/services/shop/billing/invoice.rb": (
                "module Shop\n  module Billing\n    class Invoice\n    end\n  end\nend\n"
            ),
            "app/services/shop/order.rb": "module Shop\n  class Order\n  end\nend\n",
            "app/controllers/shop/orders_controller.rb": (
                "module Shop\n"
                "  class OrdersController\n"
                "    def show\n"
                "      order = Order.find(1)\n"
                "      Billing::Invoice.new(order)\n"
                "      ::Order.first\n"
                "      User.first\n"
                "    end\n"
                "  end\n"
                "end\n"
            ),
        }
    )

    source = "app/controllers/shop/orders_controller.rb"
    assert {key: weight for key, weight in _edges(graph).items() if key[0] == source} == {
        (source, "app/services/shop/order.rb"): 1,  # `Order` inside `Shop` is `Shop::Order`
        (source, "app/services/shop/billing/invoice.rb"): 1,
        (source, "app/models/order.rb"): 1,  # `::Order` is the top-level one
        (source, "app/models/user.rb"): 1,
    }
    assert _edges(graph)[("app/models/order.rb", "app/models/application_record.rb")] == 1


def test_ruby_requires_reopened_classes_and_externals() -> None:
    graph = _graph(
        {
            "lib/acme/client.rb": "module Acme\n  class Client\n  end\nend\n",
            "lib/acme/config.rb": "module Acme\n  Config = Struct.new(:url)\nend\n",
            "lib/acme.rb": (
                'require "json"\nrequire "faraday"\nrequire "acme/client"\n'
                'require_relative "acme/config"\n\n'
                "module Acme\n  def self.client\n    Client.new(Config.new)\n  end\nend\n"
            ),
            "lib/patch_a.rb": "class String\n  def a; end\nend\n",
            "lib/patch_b.rb": "class String\n  def b; end\nend\n",
            "lib/uses.rb": "module Uses\n  def self.x\n    String.new\n  end\nend\n",
        }
    )

    assert {key: weight for key, weight in _edges(graph).items() if key[0] == "lib/acme.rb"} == {
        ("lib/acme.rb", "lib/acme/client.rb"): 2,  # the `require` and `Client`
        ("lib/acme.rb", "lib/acme/config.rb"): 2,  # the `require_relative` and `Config`
    }
    assert not [key for key in _edges(graph) if key[0] == "lib/uses.rb"]  # reopened: ambiguous
    assert graph.external["lib/acme.rb"] == {"faraday"}
