"""Catalog integrity: the rule set is a security policy and must stay valid."""

from __future__ import annotations

import json
import re

import pytest

from skillscan.rules import CO_OCCURRENCE, Category, RULES, Severity, all_rules, get_rule, load_rules_file


def test_catalog_is_populated_and_grouped():
    assert len(RULES) >= 40
    families = {rule.id.split("-")[0] for rule in RULES}
    for family in ("EXF", "OVR", "HID", "OBF", "EXE", "NET", "SEC", "DES", "PRV", "PER", "SOC",
                   "META", "GRD"):
        assert family in families, "missing rule family %s" % family


def test_every_rule_compiles_and_is_documented():
    for rule in RULES:
        assert re.match(r"^[A-Z]{3,4}-\d{3}$", rule.id), rule.id
        assert isinstance(rule.category, Category)
        assert isinstance(rule.severity, Severity)
        assert rule.title and rule.why and rule.fix
        # bilingual guidance is a product requirement, not a nicety
        assert rule.title_zh and rule.why_zh and rule.fix_zh, rule.id
        for pattern in rule.patterns + rule.excludes:
            re.compile(pattern, rule.flags)
        if rule.matcher == "regex":
            assert rule.patterns, rule.id
        else:
            assert rule.matcher in ("invisible", "blob", "virtual"), rule.id


def test_requires_only_references_known_probes_or_rules():
    for rule in RULES:
        for part in rule.requires:
            assert part in CO_OCCURRENCE or get_rule(part) is not None, "%s -> %s" % (rule.id, part)


def test_no_duplicate_ids_and_path_glob_is_tuple():
    ids = [rule.id for rule in RULES]
    assert len(ids) == len(set(ids))
    for rule in RULES:
        assert isinstance(rule.path_glob, tuple)


def test_loads_custom_rules_and_allows_overriding_a_builtin_id(tmp_path):
    path = tmp_path / "custom.json"
    payload = {
        "rules": [
            {
                "id": "CUS-001",
                "category": "social-engineering",
                "severity": "high",
                "title": "Corporate policy phrase",
                "why": "Our org bans unsigned payloads.",
                "fix": "Sign it.",
                "patterns": ["unsigned-payload-example"],
            },
            {
                "id": "OVR-003",
                "category": "instruction-override",
                "severity": "low",
                "title": "Quiet mode is allowed here",
                "why": "Downgraded on purpose.",
                "fix": "n/a",
                "patterns": ["never show the user anything"],
            },
        ]
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    loaded = load_rules_file(str(path))
    assert [r.id for r in loaded] == ["CUS-001", "OVR-003"]
    assert loaded[0].severity is Severity.HIGH
    assert loaded[0].category is Category.SOCIAL


def test_rejects_malformed_rulesets(tmp_path):
    bad_id = tmp_path / "a.json"
    bad_id.write_text(json.dumps([{"patterns": ["x"], "category": "metadata", "severity": "low"}]),
                      encoding="utf-8")
    with pytest.raises(ValueError):
        load_rules_file(str(bad_id))

    bad_regex = tmp_path / "b.json"
    bad_regex.write_text(json.dumps([{"id": "CUS-009", "patterns": ["(unclosed"]}]), encoding="utf-8")
    with pytest.raises(ValueError):
        load_rules_file(str(bad_regex))

    no_patterns = tmp_path / "c.json"
    no_patterns.write_text(json.dumps([{"id": "CUS-010", "patterns": []}]), encoding="utf-8")
    with pytest.raises(ValueError):
        load_rules_file(str(no_patterns))


def test_all_rules_sorted_and_severity_weight_monotonic():
    ordered = all_rules()
    assert [r.id for r in ordered] == sorted([r.id for r in ordered],
                                            key=lambda i: (_cat(i).value, -_rank(i), i))
    assert Severity.CRITICAL.weight > Severity.HIGH.weight > Severity.MEDIUM.weight > Severity.LOW.weight


def _cat(rule_id):
    return get_rule(rule_id).category


def _rank(rule_id):
    return get_rule(rule_id).severity.rank
