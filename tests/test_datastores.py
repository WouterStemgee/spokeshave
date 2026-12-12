"""Data stores, entities and data coupling (SPEC §9.2.3, §9.2.4), one fixture per framework."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from conftest import GitRepo
from spokeshave.analysis import Corrections, Snapshot, analyse_sources
from spokeshave.architecture import Evidence, Settings, analyse
from spokeshave.cli import main
from spokeshave.config import ConfigError, load_config
from spokeshave.datastores import DataModel, statement_tables
from spokeshave.layout import Layout
from spokeshave.model import load_model
from spokeshave.scope import ScopeRules

FIXTURES = Path(__file__).parent / "fixtures" / "datastores"


def _snapshot(name: str) -> tuple[Snapshot, dict[str, Any]]:
    folder = FIXTURES / name
    expected: dict[str, Any] = json.loads((folder / "expected.json").read_text())
    sources = {
        path.relative_to(folder).as_posix(): path.read_bytes()
        for path in sorted(folder.rglob("*"))
        if path.is_file() and path.name != "expected.json"
    }
    rules = ScopeRules(source_roots=tuple(expected["roots"]))
    return analyse_sources(sources, rules, load_model()), expected


@pytest.mark.parametrize("name", sorted(path.name for path in FIXTURES.iterdir()))
def test_framework_fixture(name: str) -> None:
    snapshot, expected = _snapshot(name)
    model = snapshot.data_model()
    coupling = snapshot.data_coupling()
    entities = {
        key: {
            "table": entity.table,
            "framework": entity.framework,
            "path": entity.path,
            "line": entity.line,
        }
        for key, entity in model.entities.items()
    }
    access = {module: sorted(found) for module, found in model.accessed_by().items()}
    assert entities == expected["entities"]
    assert access == expected["access"]
    assert {key: len(users) for key, users in coupling.users.items()} == expected["users"]
    assert {store: round(value, 4) for store, value in coupling.stores.items()} == expected[
        "stores"
    ]


# -- data coupling in the architecture model ---------------------------------------------------


def test_components_and_stores_are_rated_on_data_coupling() -> None:
    snapshot, _ = _snapshot("jpa")
    settings = Settings(layout=Layout(roots=("src",)), process_metrics=False)
    result = analyse(
        snapshot.graph(),
        snapshot.module_loc(),
        snapshot.model,
        settings,
        evidence=Evidence(data=snapshot.data_coupling()),
    )
    values = {path: c.values["data_coupling"] for path, c in result.components.items()}
    # billing accesses Invoice (1 component) and Order (3): 2.0; orders and reports access
    # Order only; legacy accesses nothing.
    assert values == {
        "src": 2.0,
        "src/billing": 2.0,
        "src/legacy": None,
        "src/orders": 3.0,
        "src/reports": 3.0,
    }
    assert result.components["src/billing"].ratings["data_coupling"] == pytest.approx(2.5)
    assert [store.to_dict() for store in result.data_stores] == [
        {"name": "default", "entities": 1, "accessed": 1, "data_coupling": 1.0, "rating": 5.5},
        {"name": "sales", "entities": 2, "accessed": 1, "data_coupling": 3.0, "rating": 1.5},
    ]


def test_without_entities_data_coupling_is_not_measured() -> None:
    sources = {"src/a/x.py": b"from b.y import f\n\n\ndef g():\n    return f()\n"}
    sources["src/b/y.py"] = b"def f():\n    return 1\n"
    snapshot = analyse_sources(sources, ScopeRules(source_roots=("src",)), load_model())
    result = analyse(
        snapshot.graph(),
        snapshot.module_loc(),
        snapshot.model,
        Settings(layout=Layout(roots=("src",)), process_metrics=False),
        evidence=Evidence(data=snapshot.data_coupling()),
    )
    assert all(c.values["data_coupling"] is None for c in result.components.values())
    assert result.data_stores == ()


@pytest.mark.parametrize(
    ("value", "rating"),
    [(0.5, 5.5), (1.0, 5.5), (1.125, 5.0), (1.5, 3.5), (2.5, 2.0), (6.0, 0.5), (9.0, 0.5)],
)
def test_data_coupling_has_its_own_rating_points(value: float, rating: float) -> None:
    assert load_model().rate_architecture("data_coupling", value) == pytest.approx(rating)


def test_merged_stores_are_one_store() -> None:
    folder = FIXTURES / "jpa"
    sources = {
        path.relative_to(folder).as_posix(): path.read_bytes()
        for path in sorted(folder.rglob("*"))
        if path.is_file() and path.name != "expected.json"
    }
    merges: tuple[dict[str, object], ...] = ({"name": "main", "stores": ["sales", "default"]},)
    snapshot = analyse_sources(
        sources,
        ScopeRules(source_roots=("src",)),
        load_model(),
        corrections=Corrections(merge_data_stores=merges),
    )
    assert set(snapshot.data_model().stores.values()) == {"main"}
    assert snapshot.data_coupling().stores == {"main": 2.0}


# -- what counts as access ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("literal", "tables"),
    [
        ("SELECT id, total FROM orders WHERE id = ?", [(None, "orders")]),
        (
            "select count(*) from sales.orders o join customers c on c.id = o.c",
            [
                ("sales", "orders"),
                (None, "customers"),
            ],
        ),
        ("INSERT INTO [dbo].[Orders] (id) VALUES (1)", [("dbo", "Orders")]),
        ('UPDATE "orders" SET total = 0', [(None, "orders")]),
        ("DELETE FROM orders", [(None, "orders")]),
        ("SELECT * FROM {table}", []),
        ("SELECT 1 FROM dual", []),
        ("SELECT * FROM information_schema.tables", []),
        ("Select a file from the list", []),
        ("Update the order from the menu", []),
        ("the orders from select", []),
    ],
)
def test_sql_statements_in_literals(literal: str, tables: list[tuple[str | None, str]]) -> None:
    assert statement_tables(literal) == tables


def test_a_table_name_two_entities_share_gives_no_access() -> None:
    sources = {
        "src/db/schema.sql": b"CREATE TABLE a.items (id int);\nCREATE TABLE b.items (id int);\n",
        "src/one/repo.py": b'def f(c):\n    c.execute("SELECT id FROM items")\n',
        "src/two/repo.py": b'def f(c):\n    c.execute("SELECT id FROM b.items")\n',
    }
    snapshot = analyse_sources(sources, ScopeRules(source_roots=("src",)), load_model())
    assert snapshot.data_model().accessed_by() == {"src/two/repo.py": {"b/items"}}


def test_sql_in_comments_and_commented_declarations_count_for_nothing() -> None:
    sources = {
        "src/one/Repo.java": (
            b"package one;\n\n// @Entity\nclass Repo {\n"
            b'    // String q = "SELECT id FROM orders";\n'
            b'    /* String r = "DELETE FROM orders"; */\n}\n'
        ),
    }
    snapshot = analyse_sources(sources, ScopeRules(source_roots=("src",)), load_model())
    assert snapshot.data_model().entities == {}


# -- configuration and output ------------------------------------------------------------------


@pytest.mark.parametrize(
    "setting",
    [
        'merge_data_stores = [{ name = "main" }]',
        'merge_data_stores = [{ name = "main", stores = [] }]',
        'merge_data_stores = [{ stores = ["a"] }]',
        'merge_data_stores = [{ name = "main", stores = ["a"], into = "x" }]',
    ],
)
def test_invalid_store_merges_are_reported_at_load(git_repo: GitRepo, setting: str) -> None:
    repo = git_repo({"spokeshave.toml": f"[architecture]\n{setting}\n"})
    with pytest.raises(ConfigError, match="merge_data_stores"):
        load_config(repo, environ={})


def test_the_graph_export_and_ratings_show_entities(
    git_repo: GitRepo, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = FIXTURES / "sqlalchemy"
    files = {
        path.relative_to(folder).as_posix(): path.read_text()
        for path in sorted(folder.rglob("*.py"))
    }
    repo = git_repo(files)

    assert main(["-C", str(repo), "architecture", "graph", "--format", "json"]) == 0
    graph = json.loads(capsys.readouterr().out)
    assert main(["-C", str(repo), "architecture", "graph", "--format", "csv"]) == 0
    rows = capsys.readouterr().out.splitlines()
    assert main(["-C", str(repo), "ratings", "--format", "json"]) == 0
    ratings = json.loads(capsys.readouterr().out)

    assert [entity["id"] for entity in graph["entities"]] == [
        "bank/Account",
        "bank/ledger",
        "default/Hero",
    ]
    data_edges = [edge for edge in graph["edges"] if edge["type"] == "DATA_ACCESS"]
    assert {(edge["source"], edge["target"]) for edge in data_edges} == {
        ("api/routes.py", "bank/Account"),
        ("api/routes.py", "bank/ledger"),
        ("api/routes.py", "default/Hero"),
        ("jobs/sync.py", "bank/Account"),
    }
    assert "jobs/sync.py,bank/Account,DATA_ACCESS,1,false" in rows
    stores = {store["name"]: store for store in ratings["architecture"]["data_stores"]}
    assert stores["bank"]["data_coupling"] == 1.5


# -- review regressions ------------------------------------------------------------------------


def _model(files: dict[str, str]) -> DataModel:
    sources = {path: text.encode() for path, text in files.items()}
    return analyse_sources(sources, ScopeRules(source_roots=("src",)), load_model()).data_model()


@pytest.mark.parametrize(
    "literal",
    [
        "Delete from cart",
        "Select one from the list",
        "select one from the list",
        "delete from cart",
        "Update the order set",
        "SELECT * FROM [dbo].[Order Details]",
        "select * from generate_series(1, 10)",
    ],
)
def test_sentences_and_functions_are_no_tables(literal: str) -> None:
    assert statement_tables(literal) == []


def test_join_inside_a_quoted_value_is_no_table() -> None:
    literal = "SELECT id FROM users WHERE name = 'join groups'"
    assert statement_tables(literal) == [(None, "users")]


def test_declarations_in_strings_and_comments_declare_nothing() -> None:
    model = _model(
        {
            "src/a/Doc.java": (
                'package a;\n\npublic class Doc {\n    String s = "@Entity class Fake";\n}\n'
            ),
            "src/b/doc.py": 'class User:\n    """__tablename__ = "users" """\n',
            "src/c/doc.ts": 'export const s = "@Entity() class Fake {}";\nexport class Real {}\n',
            "src/d/schema.sql": "/* CREATE TABLE legacy_orders (id int); */\n",
        }
    )
    assert model.entities == {}


def test_a_table_call_without_sqlalchemy_metadata_is_no_table() -> None:
    model = _model(
        {
            "src/a/view.py": 'from rich.table import Table\n\nSUMMARY = Table("Name", "Value")\n',
            "src/b/db.py": (
                "import sqlalchemy as sa\n\nmetadata = sa.MetaData()\n"
                'events = sa.Table("events", metadata)\nrows = sa.Table("x", "y")\n'
            ),
        }
    )
    assert list(model.entities) == ["default/events"]


def test_prisma_access_needs_a_prisma_client() -> None:
    model = _model(
        {
            "src/prisma/schema.PRISMA": "model User {\n  id Int @id\n}\n",
            "src/a/ok.ts": (
                "export const f = (prisma: any) => prisma.user.findMany();\n"
                "export class S {\n  constructor(private prisma: any) {}\n"
                "  g() { return this.prisma.user.count(); }\n}\n"
            ),
            "src/b/no.ts": (
                "export function f(store: any, window: any) {\n"
                "  // prisma.user.findMany()\n"
                "  store.user.update({});\n  return window.session.count();\n}\n"
            ),
        }
    )
    assert list(model.entities) == ["default/User"]
    assert model.accessed_by() == {"src/a/ok.ts": {"default/User"}}


def test_a_table_declared_again_in_sql_is_the_same_entity() -> None:
    model = _model(
        {
            "src/prisma/schema.prisma": "model User {\n  id Int @id\n}\n",
            "src/prisma/migrations/1/migration.sql": 'CREATE TABLE "User" (id int);\n',
            "src/db/V1__init.sql": "CREATE TABLE audit (id int);\n",
            "src/db/V7__again.sql": "CREATE TABLE audit (id int);\n",
            "src/r/report.py": (
                "def f(c):\n    c.execute('SELECT * FROM \"User\"')\n"
                '    c.execute("SELECT * FROM audit")\n'
            ),
        }
    )
    assert sorted(model.entities) == ["default/User", "default/audit"]
    assert model.accessed_by() == {"src/r/report.py": {"default/User", "default/audit"}}


def test_django_meta_inheritance_and_methods_do_not_confuse_models() -> None:
    model = _model(
        {
            "src/shop/models.py": (
                "from django.db import models\n\n\n"
                "class BaseModel(models.Model):\n    class Meta:\n        abstract = True\n\n\n"
                "class Order(BaseModel):\n    class Meta(BaseModel.Meta):\n"
                "        db_table = 'orders'\n\n"
                "    def archive(self):\n        proxy = True\n        return proxy\n"
            ),
            "src/ml/net.py": (
                '"""Unlike django, this is Keras."""\nfrom keras import models\n\n\n'
                "class Net(models.Model):\n    pass\n"
            ),
            "src/r/q.py": 'def f(c):\n    return c.execute("SELECT * FROM orders")\n',
        }
    )
    assert {key: entity.table for key, entity in model.entities.items()} == {
        "default/Order": "orders"
    }
    assert model.accessed_by() == {"src/r/q.py": {"default/Order"}}


def test_python_tables_are_top_level_classes_with_their_own_tablename() -> None:
    model = _model(
        {
            "src/db/models.py": (
                "from sqlmodel import SQLModel\n\n\nclass HeroBase(SQLModel):\n    name: str\n\n\n"
                "class Hero(HeroBase, table=True):\n    id: int\n\n\n"
                "class Outer:\n    class Inner(Base):\n        __tablename__ = 'inner'\n"
            ),
        }
    )
    assert {key: entity.table for key, entity in model.entities.items()} == {"default/Hero": "hero"}


def test_only_a_db_context_declares_entities() -> None:
    model = _model(
        {
            "src/Data/Contexts.cs": (
                "public class AppContext : IdentityDbContext<AppUser>\n{\n"
                "    public DbSet<Order> Orders { get; set; }\n}\n\n"
                "public class Cache\n{\n    public DbSet<Basket> Baskets { get; set; }\n}\n"
            ),
        }
    )
    assert list(model.entities) == ["AppContext/Order"]


def test_jpa_names_come_from_the_table_then_the_entity() -> None:
    model = _model(
        {
            "src/a/Customer.java": (
                "package a;\n\n@Entity\n"
                '@Table(indexes = @Index(name = "idx_email", columnList = "email"))\n'
                "public class Customer {}\n"
            ),
            "src/a/Purchase.java": (
                'package a;\n\n@Entity(name = "PurchaseOrder")\npublic class Purchase {}\n'
            ),
        }
    )
    assert {key: entity.table for key, entity in model.entities.items()} == {
        "default/Customer": "Customer",
        "default/Purchase": "PurchaseOrder",
    }
