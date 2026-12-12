"""Built-in security and reliability rules: what they flag and what they leave alone."""

from __future__ import annotations

import pytest

from spokeshave.builtin_rules import RULES_BY_ID, SourceFile, scan

CASES = [
    # (rule, language, line, flagged)
    ("security/spokeshave/hardcoded-credential", "python", 'DB_PASSWORD = "s3cr3t-Pa55w0rd"', True),
    (
        "security/spokeshave/hardcoded-credential",
        "typescript",
        "const apiKey = 'AKIA1234567890XYZ';",
        True,
    ),
    ("security/spokeshave/hardcoded-credential", "go", 'clientSecret := "0123456789abcdef"', True),
    (
        "security/spokeshave/hardcoded-credential",
        "python",
        'password = os.environ["DB_PASSWORD"]',
        False,
    ),
    ("security/spokeshave/hardcoded-credential", "python", 'password = "<your-password>"', False),
    ("security/spokeshave/hardcoded-credential", "python", 'if password == "abcdefghij":', False),
    ("security/spokeshave/hardcoded-credential", "python", 'password_field = "password"', False),
    ("security/spokeshave/hardcoded-credential", "python", 'token = "short"', False),
    ("security/spokeshave/weak-hash", "python", "digest = hashlib.md5(data).hexdigest()", True),
    ("security/spokeshave/weak-hash", "python", "hashlib.sha1(data, usedforsecurity=False)", False),
    ("security/spokeshave/weak-hash", "javascript", "crypto.createHash('sha1')", True),
    ("security/spokeshave/weak-hash", "java", 'MessageDigest.getInstance("MD5")', True),
    ("security/spokeshave/weak-hash", "java", 'MessageDigest.getInstance("SHA-256")', False),
    (
        "security/spokeshave/tls-verification-disabled",
        "python",
        "requests.get(url, verify=False)",
        True,
    ),
    (
        "security/spokeshave/tls-verification-disabled",
        "python",
        "requests.get(url, verify=True)",
        False,
    ),
    (
        "security/spokeshave/tls-verification-disabled",
        "go",
        "&tls.Config{InsecureSkipVerify: true}",
        True,
    ),
    (
        "security/spokeshave/tls-verification-disabled",
        "typescript",
        "{ rejectUnauthorized: false }",
        True,
    ),
    (
        "security/spokeshave/command-injection",
        "python",
        'subprocess.run(f"ls {path}", shell=True)',
        True,
    ),
    (
        "security/spokeshave/command-injection",
        "python",
        'subprocess.run("ls -l", shell=True)',
        False,
    ),
    ("security/spokeshave/command-injection", "python", "subprocess.run(['ls', path])", False),
    ("security/spokeshave/command-injection", "python", 'os.system("rm " + name)', True),
    ("security/spokeshave/command-injection", "javascript", "exec(`git log ${ref}`)", True),
    ("security/spokeshave/command-injection", "javascript", "exec('git status')", False),
    ("security/spokeshave/code-injection", "python", "result = eval(expression)", True),
    ("security/spokeshave/code-injection", "python", "model.eval()", False),
    ("security/spokeshave/code-injection", "python", "ast.literal_eval(text)", False),
    ("security/spokeshave/code-injection", "javascript", "const f = new Function(body);", True),
    (
        "security/spokeshave/sql-injection",
        "python",
        'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")',
        True,
    ),
    (
        "security/spokeshave/sql-injection",
        "python",
        'cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))',
        False,
    ),
    (
        "security/spokeshave/sql-injection",
        "typescript",
        "db.query(`SELECT * FROM t WHERE a = ${a}`)",
        True,
    ),
    (
        "security/spokeshave/sql-injection",
        "java",
        'stmt.executeQuery("SELECT * FROM t WHERE a = " + a)',
        True,
    ),
    (
        "security/spokeshave/sql-injection",
        "go",
        'db.Query(fmt.Sprintf("SELECT * FROM t WHERE a = %s", a))',
        True,
    ),
    ("security/spokeshave/unsafe-deserialization", "python", "obj = pickle.loads(blob)", True),
    (
        "security/spokeshave/unsafe-deserialization",
        "python",
        "yaml.load(text, Loader=yaml.SafeLoader)",
        False,
    ),
    ("security/spokeshave/unsafe-deserialization", "python", "yaml.load(text)", True),
    ("security/spokeshave/debug-enabled", "python", "app.run(host='0.0.0.0', debug=True)", True),
    ("reliability/spokeshave/bare-except", "python", "    except:", True),
    ("reliability/spokeshave/bare-except", "python", "    except ValueError:", False),
    (
        "reliability/spokeshave/mutable-default-argument",
        "python",
        "def add(item, bucket=[]):",
        True,
    ),
    (
        "reliability/spokeshave/mutable-default-argument",
        "python",
        "def add(item, bucket=None):",
        False,
    ),
    ("reliability/spokeshave/swallowed-exception", "python", "    except OSError: pass", True),
    ("reliability/spokeshave/swallowed-exception", "typescript", "} catch (e) {}", True),
]


@pytest.mark.parametrize(("rule", "language", "line", "flagged"), CASES)
def test_rule(rule: str, language: str, line: str, flagged: bool) -> None:
    assert RULES_BY_ID[rule].matches(language, line) is flagged


def test_scan_reports_code_lines_only_with_stable_fingerprints() -> None:
    lines = ['# password = "s3cr3t-Pa55w0rd"', 'password = "s3cr3t-Pa55w0rd"', "x = 1"]
    source = SourceFile("app/config.py", "python", lines, frozenset({2, 3}))

    first = scan([source], "security")
    moved = scan(
        [SourceFile("app/config.py", "python", ["", *lines], frozenset({3, 4}))], "security"
    )

    assert [(f.rule, f.location.start_line, f.cwe) for f in first] == [
        ("security/spokeshave/hardcoded-credential", 2, (798,))
    ]
    assert moved[0].location.start_line == 3
    assert moved[0].fingerprint == first[0].fingerprint


def test_disabled_rules_are_skipped() -> None:
    source = SourceFile("a.py", "python", ["eval(x)"], frozenset({1}))
    assert scan([source], "security", frozenset({"security/spokeshave/code-injection"})) == []
