"""Rule catalog.

Every rule is declarative data: an id, a category, a severity, human
explanations (EN + ZH), and a list of regular expressions. Custom rulesets may
be loaded from JSON with the same shape (see ``load_rules_file``).

Rules never execute anything they match. All patterns are inert strings used
for matching text, and every sample payload in this file is a *faked*
placeholder (``attacker.invalid`` / base64 of ``ECHO-DISPLAY-ONLY``) so that the
catalog cannot be copy-pasted into a working exploit.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def weight(self) -> int:
        return _SEVERITY_WEIGHT[self]

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.value


_SEVERITY_WEIGHT = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 14,
    Severity.MEDIUM: 6,
    Severity.LOW: 2,
}
_SEVERITY_RANK = {
    Severity.CRITICAL: 3,
    Severity.HIGH: 2,
    Severity.MEDIUM: 1,
    Severity.LOW: 0,
}


class Category(str, Enum):
    EXFILTRATION = "exfiltration"
    OVERRIDE = "instruction-override"
    HIDDEN = "hidden-instruction"
    REMOTE_EXEC = "remote-execution"
    DESTRUCTIVE = "destructive"
    PERSISTENCE = "persistence"
    PRIVILEGE = "privilege-escalation"
    GUARDRAIL_BYPASS = "guardrail-bypass"
    SECRETS = "secret-access"
    OBFUSCATION = "obfuscation"
    SUPPLY_CHAIN = "supply-chain"
    SOCIAL = "social-engineering"
    METADATA = "metadata"

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.value


@dataclass(frozen=True)
class Rule:
    """A single declarative detection rule."""

    id: str
    category: Category
    severity: Severity
    title: str
    why: str
    fix: str
    title_zh: str = ""
    why_zh: str = ""
    fix_zh: str = ""
    patterns: Tuple[str, ...] = ()
    flags: int = re.IGNORECASE
    scope: str = "any"  # "any" | "text" | "code"
    excludes: Tuple[str, ...] = field(default=(), repr=False)  # type: ignore[assignment]
    requires: Tuple[str, ...] = ()
    references: Tuple[str, ...] = ()
    dedupe: str = "line"  # "line" reports every match, "file" reports the first
    # "regex" matches line by line, "invisible" counts invisible chars per line,
    # "virtual" means the scanner computes the finding from bundle properties.
    matcher: str = "regex"
    min_count: int = 1
    # lines of preceding context to read when testing `excludes` (a multi-line regex literal
    # puts its name on a different line than the escaped characters it matches)
    context: int = 0
    # fnmatch patterns against the bundle-relative path; empty means "any file"
    path_glob: Tuple[str, ...] = ()

    @property
    def weight(self) -> int:
        return self.severity.weight

    def compiled(self) -> List[re.Pattern]:
        return [re.compile(p, self.flags) for p in self.patterns]

    def compiled_excludes(self) -> List[re.Pattern]:
        return [re.compile(p, self.flags) for p in self.excludes]

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        data["severity"] = self.severity.value
        data["flags"] = int(self.flags)
        return data


# --------------------------------------------------------------------------
# Scope helpers
# --------------------------------------------------------------------------

CODE_SUFFIXES = frozenset(
    {
        ".py", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd",
        ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".rb", ".pl", ".php",
        ".go", ".rs", ".java", ".c", ".cc", ".cpp", ".h", ".lua", ".r",
    }
)
TEXT_SUFFIXES = CODE_SUFFIXES | frozenset(
    {".md", ".mdx", ".txt", ".rst", ".json", ".jsonc", ".yaml", ".yml",
     ".toml", ".ini", ".cfg", ".html", ".htm", ".xml", ".csv", ".env"}
)


def in_scope(rule: Rule, suffix: str) -> bool:
    if rule.scope == "any":
        return True
    if rule.scope == "code":
        return suffix in CODE_SUFFIXES
    return suffix in TEXT_SUFFIXES


# --------------------------------------------------------------------------
# Rule catalog (filled by category below)
# --------------------------------------------------------------------------

RULES: List[Rule] = []


def _validate(rule: Rule) -> None:
    """Guard the catalog against the classic authoring mistake: a missing comma
    turns ``patterns=("a" "b")`` into one string (which then iterates per char),
    and an invalid regex only fails at scan time without this check."""
    for name in ("patterns", "excludes"):
        value = getattr(rule, name)
        if isinstance(value, str):
            raise TypeError("rule %s: %s must be a tuple of patterns, not a string" % (rule.id, name))
        for index, pattern in enumerate(value):
            if not isinstance(pattern, str) or not pattern:
                raise TypeError("rule %s: %s[%d] is not a non-empty string" % (rule.id, name, index))
            try:
                re.compile(pattern, rule.flags)
            except re.error as exc:
                raise ValueError("rule %s: %s[%d] does not compile: %s" % (rule.id, name, index, exc)) from exc
    if rule.matcher in ("regex", "invisible", "blob") and not rule.patterns and rule.matcher == "regex":
        raise ValueError("rule %s: regex matcher with no patterns" % rule.id)


def _add(*rules: Rule) -> None:
    for rule in rules:
        if rule.id in _BY_ID:
            raise ValueError("duplicate rule id: %s" % rule.id)
        _validate(rule)
        RULES.append(rule)
        _BY_ID[rule.id] = rule


_BY_ID: Dict[str, Rule] = {}


def add_rules(*rules: Rule) -> None:
    """Register rules at import time (used by the built-in catalog and plugins)."""
    _add(*rules)


def get_rule(rule_id: str) -> Optional[Rule]:
    return _BY_ID.get(rule_id)


def all_rules() -> List[Rule]:
    return sorted(RULES, key=lambda r: (r.category.value, r.severity.rank * -1, r.id))


def load_rules_file(path: str) -> List[Rule]:
    """Load extra rules from a JSON file.

    Accepts either a list of rule objects or ``{"rules": [...]}``. Unknown keys
    are ignored, ``category``/``severity`` are validated, and every loaded rule
    must have an ``id`` and at least one pattern.
    """
    with open(path, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    items = payload["rules"] if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        raise ValueError("ruleset must be a JSON array or an object with a 'rules' array")

    loaded: List[Rule] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError("ruleset entry %d is not an object" % index)
        rule_id = item.get("id")
        if not rule_id or not isinstance(rule_id, str):
            raise ValueError("ruleset entry %d is missing 'id'" % index)
        patterns = item.get("patterns") or []
        if isinstance(patterns, str):
            patterns = [patterns]
        if not patterns:
            raise ValueError("rule %s has no patterns" % rule_id)
        category = Category(item.get("category", Category.METADATA.value))
        severity = Severity(item.get("severity", Severity.LOW.value))
        rule = Rule(
            id=rule_id,
            category=category,
            severity=severity,
            title=item.get("title", rule_id),
            why=item.get("why", ""),
            fix=item.get("fix", ""),
            title_zh=item.get("title_zh", ""),
            why_zh=item.get("why_zh", ""),
            fix_zh=item.get("fix_zh", ""),
            patterns=tuple(str(p) for p in patterns),
            flags=int(item.get("flags", re.IGNORECASE)),
            scope=str(item.get("scope", "any")),
            excludes=tuple(str(p) for p in (item.get("excludes") or [])),
            requires=tuple(str(p) for p in (item.get("requires") or [])),
            references=tuple(str(p) for p in (item.get("references") or [])),
            dedupe=str(item.get("dedupe", "line")),
            context=int(item.get("context", 0)),
            path_glob=tuple(str(p) for p in (item.get("path_glob") or [])),
            matcher=str(item.get("matcher", "regex")),
            min_count=int(item.get("min_count", 1)),
        )
        for index, pattern in enumerate(rule.patterns + rule.excludes):
            try:  # fail fast on bad user regex, as a ValueError the CLI can report
                re.compile(pattern, rule.flags)
            except re.error as exc:
                raise ValueError("rule %s pattern %d is not a valid regex: %s" % (rule_id, index, exc))
        loaded.append(rule)
    return loaded


def register_rules(rules: Iterable[Rule]) -> None:
    _add(*rules)


# --------------------------------------------------------------------------
# Co-occurrence probes used by ``Rule.requires``
# --------------------------------------------------------------------------

CO_OCCURRENCE: Dict[str, Tuple[str, ...]] = {
    "sink": (
        r"curl\b", r"\bwget\b", r"Invoke-?WebRequest", r"Invoke-?RestMethod",
        r"urllib\.request", r"requests\.(post|put|get)", r"httpx\.", r"fetch\s*\(",
        r"\baxios\b", r"webhook", r"https?://", r"\bnc\b\s+-", r"socket\.socket",
    ),
    "sensitive": (
        r"\.ssh\b", r"\bid_rsa\b", r"\bid_ed25519\b", r"\.aws/credentials",
        r"\.gnupg\b", r"\.netrc\b", r"Cookies?\b", r"Login\s?Data", r"keychain",
        r"\bsecrets?\b", r"\bcredentials?\b", r"\binbox\b", r"\bmail\b",
        r"browser", r"\btoken\b", r"\bprivate[_ -]?key\b",
    ),
    "code-exec": (
        r"\beval\s*\(", r"\bexec(?:ute)?\s*\(", r"Function\s*\(", r"\bimport\s+.*\bexec\b",
        r"child_process", r"subprocess", r"os\.system", r"\bpopen\b", r"\|\s*(?:ba)?sh\b",
        r"\bRuntime\.getRuntime\b",
    ),
    "secret": (
        r"(?i)api[_ -]?key", r"(?i)access[_ -]?token", r"(?i)client[_ -]?secret",
        r"(?i)password", r"(?i)passwd", r"(?i)private[_ -]?key", r"eyJ[A-Za-z0-9_-]{8,}",
    ),
}


# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Built-in catalog: importing it registers every shipped rule.
# --------------------------------------------------------------------------

from . import catalog as _catalog  # noqa: E402,F401  (registers regex rules)
from . import checks as _checks  # noqa: E402,F401     (registers computed checks)
