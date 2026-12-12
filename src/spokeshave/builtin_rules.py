"""Spokeshave's built-in security and reliability rules (SPEC §9.3.1, §9.4).

A small rule set chosen for precision over recall. Rules match single lines of code (comments and
blank lines are skipped) with patterns per language. Their IDs are stable whichever engine runs
them: `security/spokeshave/<rule>` and `reliability/spokeshave/<rule>`. Severities here apply until
the CWE benchmark gives a finding its score (SPEC §9.3.3).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from spokeshave.findings import Finding, Location, register
from spokeshave.findings import Rule as RuleDocumentation
from spokeshave.languages import LANGUAGES
from spokeshave.security import Located, fingerprints

PYTHON = ("python",)
SCRIPT = ("javascript", "typescript")
JVM = ("java", "kotlin")
ALL = tuple(language.name for language in LANGUAGES)

_PLACEHOLDER = re.compile(
    r"^(?:<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|%\(?\w*\)?s|x{4,}|\*{4,}|changeme|change[-_]?me|"
    r"example\w*|dummy\w*|placeholder\w*|password\w*|secret\w*|redacted|todo|null|none|test\w*)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Rule:
    """A built-in rule: patterns per language, and patterns that clear a match on the same line."""

    model: str
    name: str
    title: str
    cwe: tuple[int, ...]
    severity: str
    patterns: dict[tuple[str, ...], tuple[re.Pattern[str], ...]]
    unless: tuple[re.Pattern[str], ...] = ()
    requires: tuple[re.Pattern[str], ...] = ()  # must also appear somewhere on the line
    files: re.Pattern[str] | None = None  # only files whose path matches

    @property
    def rule_id(self) -> str:
        return f"{self.model}/spokeshave/{self.name}"

    def matches(self, language: str, line: str) -> bool:
        patterns = next(
            (found for languages, found in self.patterns.items() if language in languages), ()
        )
        hit = next((match for pattern in patterns if (match := pattern.search(line))), None)
        if hit is None or any(pattern.search(line) for pattern in self.unless):
            return False
        if not all(pattern.search(line) for pattern in self.requires):
            return False
        groups = hit.groupdict()
        if _REFERENCE_NAME.search(groups.get("suffix") or ""):
            return False
        secret = groups.get("value")
        return secret is None or _looks_secret(secret)


# Names that hold where a credential lives or how it is used, not the credential itself.
_REFERENCE_NAME = re.compile(
    r"(?i)(?:url|uri|path|file|dir|name|header|pattern|regex|template|arn|id|field|label|"
    r"length|type|env|var|prompt|hint|policy)s?$"
)
# Values that are a location, a pattern or a template rather than a credential.
_REFERENCE_VALUE = re.compile(
    r"^(?:[a-z][a-z0-9+.-]*://|arn:|~?/|\.{1,2}/|\^)|\$$|\{\{|\$\{|%s|\{\}|"
    r"\.(?:html?|txt|json|ya?ml|pem|key|crt|env|toml|ini|cfg|conf)$",
    re.IGNORECASE,
)


def _looks_secret(value: str) -> bool:
    """A literal that could be a credential: not a placeholder, not a path, URL, pattern or
    template, and not a plain word (it holds a digit, or a symbol other than `-` and `_`), so
    labels and option names are left alone."""
    if _PLACEHOLDER.match(value) or _REFERENCE_VALUE.search(value):
        return False
    return any(char.isdigit() for char in value) or any(
        not char.isalnum() and char not in "-_" for char in value
    )


def _p(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(pattern) for pattern in patterns)


_SQL = r"(?i:\b(?:select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from)\b)"

RULES: tuple[Rule, ...] = (
    Rule(
        "security",
        "hardcoded-credential",
        "A password, secret, key or token written as a literal in code.",
        (798,),
        "high",
        {
            ALL: _p(
                r"(?i)(?:^|[\s{,(;$@*&]|['\"])[\w.]*(?:password|passwd|secret|api_?key|access_?key|"
                r"auth_?token|private_?key|client_?secret)(?P<suffix>\w*)['\"]?"
                r"(?:\s*:\s*&?'?\w*\s*[\w.<>\[\]?]+)?\s*(?::=|=|:)\s*['\"]"
                r"(?P<value>[^'\"\s]{8,})['\"]"
            )
        },
        unless=_p(r"(?i)os\.environ|getenv|process\.env|System\.getenv|ENV\["),
    ),
    Rule(
        "security",
        "weak-hash",
        "MD5 or SHA-1 used as a hash function; both are broken for security purposes.",
        (328,),
        "medium",
        {
            PYTHON: _p(
                r"\bhashlib\.(?:md5|sha1)\(", r"\bhashlib\.new\(\s*['\"](?i:md5|sha-?1)['\"]"
            ),
            SCRIPT: _p(r"\bcreateHash\(\s*['\"](?i:md5|sha-?1)['\"]"),
            JVM: _p(r"MessageDigest\.getInstance\(\s*\"(?i:MD5|SHA-?1)\""),
            ("go",): _p(r"\b(?:md5|sha1)\.(?:New|Sum)\("),
            ("csharp",): _p(r"\b(?:MD5|SHA1)\.Create\("),
        },
        unless=_p(r"usedforsecurity\s*=\s*False"),
    ),
    Rule(
        "security",
        "tls-verification-disabled",
        "TLS certificate or host name verification is turned off.",
        (295,),
        "high",
        {
            PYTHON: _p(
                r"\bverify\s*=\s*False\b", r"ssl\._create_unverified_context\(", r"\bCERT_NONE\b"
            ),
            SCRIPT: _p(
                r"\brejectUnauthorized\s*:\s*false\b",
                r"NODE_TLS_REJECT_UNAUTHORIZED['\"]?\]?\s*=\s*['\"]?0",
            ),
            ("go",): _p(r"\bInsecureSkipVerify\s*:\s*true\b"),
            JVM: _p(r"\b(?:NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER)\b"),
            ("csharp",): _p(r"ServerCertificate(?:Custom)?ValidationCallback\s*=.*=>\s*true"),
        },
        # Imports, and comparisons that check for the insecure setting, are not the setting.
        unless=_p(r"^\s*import\s", r"(?:==|!=|\bis\b(?:\s+not)?)\s*(?:ssl\.)?CERT_NONE"),
    ),
    Rule(
        "security",
        "command-injection",
        "A shell command built from non-literal input.",
        (78,),
        "high",
        {
            PYTHON: _p(
                r"\bsubprocess\.\w+\(\s*(?:f['\"]|[^'\"\s,)][^,)]*[+%]|[^,)]*\.format\().*\bshell\s*=\s*True",
                r"\bos\.(?:system|popen)\(\s*(?:f['\"]|[^'\")\s][^)]*|['\"][^'\"]*['\"]\s*(?:\+|%|\.format))",
            ),
            SCRIPT: _p(
                # `exec` of child_process; a regular expression's `.exec` is not a command.
                r"(?:(?<![.\w])|(?<=child_process\.)|(?<=childProcess\.)|(?<=\bcp\.))"
                r"exec(?:Sync)?\(\s*(?:`[^`]*\$\{|[^'\"`)\s][^)]*\+|['\"][^'\"]*['\"]\s*\+)"
            ),
            ("go",): _p(
                r"exec\.Command\(\s*\"(?:sh|bash)\"\s*,\s*\"-c\"\s*,\s*(?:[^\")\s]|\"[^\"]*\"\s*\+)"
            ),
        },
    ),
    Rule(
        "security",
        "code-injection",
        "Code evaluated from a non-literal string.",
        (95,),
        "high",
        {
            PYTHON: _p(r"(?<![.\w])(?<!def\s)(?:eval|exec)\s*\(\s*[^)\s'\"]"),
            SCRIPT: _p(
                r"(?<![.\w])(?<!function\s)eval\s*\(\s*[^)\s'\"`]", r"\bnew\s+Function\s*\("
            ),
        },
        # A method named eval or exec: a typed parameter, or a signature that opens a body.
        unless=_p(
            r"\b(?:eval|exec)\s*\(\s*\w+\s*:\s*\w",
            r"^\s*(?:(?:public|private|protected|static|async|override)\s+)*(?:eval|exec)"
            r"\s*\([^)]*\)\s*(?::[^=;{]+)?\{\s*$",
        ),
    ),
    Rule(
        "security",
        "sql-injection",
        "An SQL statement built by string formatting or concatenation.",
        (89,),
        "high",
        {
            PYTHON: _p(
                r"\.(?:execute|executemany|raw)\(\s*(?:f['\"]|['\"][^'\"]*['\"]\s*(?:%|\+|\.format\())"
            ),
            SCRIPT: _p(r"\.(?:query|execute|raw)\(\s*`[^`]*\$\{"),
            JVM: _p(
                r"\b(?:executeQuery|executeUpdate|execute|prepareStatement|createQuery)\(\s*\"[^\"]*\"\s*\+"
            ),
            ("go",): _p(
                r"\.(?:Query|QueryRow|Exec)(?:Context)?\(\s*(?:\w+\s*,\s*)?(?:fmt\.Sprintf\(|\"[^\"]*\"\s*\+)"
            ),
        },
        requires=_p(_SQL),
    ),
    Rule(
        "security",
        "unsafe-deserialization",
        "Data deserialized with a mechanism that can run code.",
        (502,),
        "high",
        {
            PYTHON: _p(
                r"\b(?:pickle|cPickle|dill|marshal)\.loads?\(",
                r"\byaml\.(?:unsafe_)?load\(",
            ),
            JVM: _p(r"\bnew\s+ObjectInputStream\("),
        },
        unless=_p(r"SafeLoader|safe_load|CSafeLoader|BaseLoader"),
    ),
    Rule(
        "security",
        "debug-enabled",
        "Debug mode switched on in application code.",
        (489,),
        "medium",
        {PYTHON: _p(r"\.run\(.*\bdebug\s*=\s*True\b", r"^\s*DEBUG\s*=\s*True\b")},
        unless=_p(r"\basyncio\.run\(|\bloop\.run"),  # asyncio's debug mode, not a web server's
    ),
    Rule(
        "reliability",
        "bare-except",
        "An `except:` clause without an exception type, which also catches exits and interrupts.",
        (396,),
        "low",
        {PYTHON: _p(r"^\s*except\s*:")},
    ),
    Rule(
        "reliability",
        "mutable-default-argument",
        "A mutable default argument, shared between calls.",
        (1188,),
        "low",
        {
            PYTHON: _p(
                r"^\s*(?:async\s+)?def\s+\w+\(.*=\s*(?:\[\]|\{\}|list\(\)|dict\(\)|set\(\))\s*[,)]"
            )
        },
    ),
    Rule(
        "reliability",
        "swallowed-exception",
        "An exception caught and ignored without a word.",
        (390,),
        "low",
        {
            PYTHON: _p(r"^\s*except\b[^:]*:\s*pass\s*$"),  # a comment saying why clears it
            SCRIPT: _p(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}"),
        },
    ),
)
RULES_BY_ID = {rule.rule_id: rule for rule in RULES}

_GUIDANCE = {
    "hardcoded-credential": "Read the value from the environment or a secret store, rotate the "
    "credential if it was ever committed, and keep it out of the repository.",
    "weak-hash": "Use SHA-256 or better; for passwords use a password hash (Argon2, scrypt, "
    "bcrypt). For non-security checksums, say so explicitly (Python: usedforsecurity=False).",
    "tls-verification-disabled": "Keep certificate verification on; trust a private CA by "
    "adding it to the trust store instead of switching verification off.",
    "command-injection": "Pass arguments as a list without a shell, or validate the input "
    "against an allow-list before it reaches the command.",
    "code-injection": "Do not evaluate strings as code; parse the data you need (for example "
    "with a JSON parser or ast.literal_eval) or dispatch through a fixed table.",
    "sql-injection": "Use parameterised queries or the query builder's placeholders; never "
    "format values into SQL text.",
    "unsafe-deserialization": "Deserialize untrusted data with a data-only format (JSON, "
    "yaml.safe_load) or verify its integrity before loading.",
    "debug-enabled": "Turn debug mode off in code that can be deployed; enable it through "
    "configuration in development only.",
    "bare-except": "Catch the specific exceptions you expect, or `Exception` at most.",
    "mutable-default-argument": "Default to None and create the list or dictionary inside "
    "the function.",
    "swallowed-exception": "Handle the exception, log it, or let it propagate; if ignoring it "
    "is right, say why in a comment.",
}
for _rule in RULES:
    register(
        RuleDocumentation(
            _rule.rule_id, _rule.model, _rule.name, _rule.title, _GUIDANCE[_rule.name]
        )
    )
register(
    RuleDocumentation(
        "security/secret",
        "security",
        "Secret",
        "A secret (a key, token or password that a secret scanner recognises) in the code.",
        "Remove it from the code and from git history, rotate it, and load it from the "
        "environment or a secret store.",
    )
)


@dataclass(frozen=True)
class SourceFile:
    """A file to scan: its path, language, lines and the line numbers that hold code."""

    path: str
    language: str
    lines: Sequence[str]
    code_lines: frozenset[int]


def scan(
    files: Iterable[SourceFile], model: str, disabled: frozenset[str] = frozenset()
) -> list[Finding]:
    """Findings of the built-in rules of one model in the given files."""
    rules = [rule for rule in RULES if rule.model == model and rule.rule_id not in disabled]
    hits: list[tuple[Rule, SourceFile, int]] = []
    sources = list(files)
    for source in sources:
        for number in sorted(source.code_lines):
            text = source.lines[number - 1] if number <= len(source.lines) else ""
            hits += [
                (rule, source, number)
                for rule in rules
                if (rule.files is None or rule.files.search(source.path))
                and rule.matches(source.language, text)
            ]
    texts = {source.path: source.lines for source in sources}
    prints = fingerprints(
        (Located(rule.rule_id, src.path, line) for rule, src, line in hits), texts
    )
    return [
        Finding(
            fingerprint=digest,
            rule=rule.rule_id,
            model=model,
            prop=None,
            severity=rule.severity,
            location=Location(source.path, line, line),
            message=rule.title,
            cwe=rule.cwe,
        )
        for (rule, source, line), digest in zip(hits, prints, strict=True)
    ]
