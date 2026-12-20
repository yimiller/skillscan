"""Accepted-findings baseline (``skillscan.baseline.json``).

Inline ``skillscan:ignore`` directives live inside the audited bundle, which
is the wrong place when the reviewer cannot edit third-party skill text.
Suppression then belongs in the reviewer's own repository, as a baseline
file committed next to the CI configuration instead of inside the bundle.

An entry is exactly ``(rule_id, path, evidence_hash)``:

* ``rule_id`` is one concrete rule. A blanket ``*`` (or ``all``) rule id is
  rejected at load time: it would turn the baseline into a mute button.
* ``path`` is the finding path relative to the scan root (falling back to
  the bundle-relative path), never an absolute operator path.
* ``evidence_hash`` is the SHA-256 of the matched evidence line plus the
  finding note. If the matched line changes, the hash changes, the entry
  stops matching and the finding comes back (fail closed).

Entries that match nothing are reported as stale so a baseline cannot rot
quietly; ``--write-baseline`` regenerates the file and prunes them.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from typing import Iterable, List, Sequence, Tuple

DEFAULT_BASELINE_NAME = "skillscan.baseline.json"
BASELINE_VERSION = 1

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_RULE_KEYS = ("rule_id", "ruleId", "rule", "id")
_PATH_KEYS = ("path", "file")
_HASH_KEYS = ("evidence_hash", "evidenceHash", "hash", "evidence")


def hash_evidence(text: str) -> str:
    """Stable hash of matched evidence. Line endings are normalised first."""
    normalized = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def normalize_path(path: str) -> str:
    clean = str(path or "").replace(os.sep, "/").replace("\\", "/").strip()
    while clean.startswith("./"):
        clean = clean[2:]
    return clean.strip("/")


@dataclass(frozen=True)
class BaselineEntry:
    """One accepted finding: a concrete rule, a path and an evidence hash."""

    rule_id: str
    path: str
    evidence_hash: str

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "path": self.path,
            "evidence_hash": self.evidence_hash,
        }

    @property
    def key(self) -> Tuple[str, str, str]:
        return (self.rule_id, self.path, self.evidence_hash.lower())

    @classmethod
    def from_dict(cls, item: object) -> "BaselineEntry":
        if not isinstance(item, dict):
            raise ValueError("baseline entry is not an object: %r" % (item,))
        rule_id = _first(item, _RULE_KEYS)
        path = _first(item, _PATH_KEYS)
        evidence = _first(item, _HASH_KEYS)
        if rule_id is None or not str(rule_id).strip():
            raise ValueError("baseline entry is missing a rule id: %r" % (item,))
        rule_id = str(rule_id).strip()
        if "*" in rule_id or rule_id.upper() == "ALL":
            raise ValueError(
                "baseline entry uses blanket rule id %r; name one concrete rule" % rule_id)
        if path is None or not str(path).strip():
            raise ValueError("baseline entry for %s is missing a path" % rule_id)
        if evidence is None or not str(evidence).strip():
            raise ValueError("baseline entry for %s is missing an evidence hash" % rule_id)
        evidence = str(evidence).strip()
        # A full hex digest is stored as-is; anything else is treated as the
        # evidence text itself and hashed, so a plaintext `evidence` field
        # still binds the entry to the exact matched line.
        digest = evidence.lower() if _HEX64.match(evidence) else hash_evidence(evidence)
        return cls(rule_id=rule_id, path=normalize_path(str(path)), evidence_hash=digest)


@dataclass
class LoadedBaseline:
    entries: List[BaselineEntry] = field(default_factory=list)
    problems: List[str] = field(default_factory=list)
    total: int = 0
    files: List[str] = field(default_factory=list)


def _first(item: dict, keys: Sequence[str]):
    for key in keys:
        if key in item and item[key] is not None:
            return item[key]
    return None


def _entries_from_payload(payload: object) -> Tuple[List[BaselineEntry], List[str], int]:
    if isinstance(payload, dict):
        items = None
        for key in ("entries", "baseline", "findings"):
            if isinstance(payload.get(key), list):
                items = payload[key]
                break
        if items is None:
            # a single entry object is also accepted
            items = [payload]
    elif isinstance(payload, list):
        items = payload
    else:
        raise ValueError("baseline must be a JSON array or an object with an 'entries' array")
    entries: List[BaselineEntry] = []
    problems: List[str] = []
    for index, item in enumerate(items):
        try:
            entries.append(BaselineEntry.from_dict(item))
        except ValueError as exc:
            problems.append("entry %d: %s" % (index, exc))
    return entries, problems, len(items)


def _load_file(path: str, strict: bool) -> LoadedBaseline:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        entries, problems, total = _entries_from_payload(payload)
    except FileNotFoundError:
        if strict:
            raise
        return LoadedBaseline(problems=["baseline file not found: %s" % path], files=[path])
    except (OSError, ValueError) as exc:
        if strict:
            raise ValueError("cannot load baseline %s: %s" % (path, exc)) from exc
        return LoadedBaseline(
            problems=["cannot load baseline %s: %s" % (path, exc)], files=[path])
    return LoadedBaseline(entries=entries, problems=problems, total=total, files=[path])


def read_baseline(path: str) -> List[BaselineEntry]:
    """Load one baseline file strictly (missing or malformed input raises)."""
    return _load_file(path, strict=True).entries


# Shorter spelling used by callers that think in terms of loading a file.
load_baseline = read_baseline
load_baseline_file = read_baseline


def resolve_baseline_entries(value: object) -> LoadedBaseline:
    """Resolve an explicit ``baseline=`` argument to entries.

    Accepts a file path, a single entry/dict, a sequence of entries or dicts,
    or ``False``/``None`` for "no baseline" (auto-discovery is the caller's
    job; ``None`` is handled there and resolves to an empty baseline here).
    """
    if value is None or value is False:
        return LoadedBaseline()
    if isinstance(value, BaselineEntry):
        return LoadedBaseline(entries=[value], total=1)
    if isinstance(value, (str, os.PathLike)):
        return _load_file(os.fspath(value), strict=True)
    if isinstance(value, dict):
        entries, problems, total = _entries_from_payload(value)
        return LoadedBaseline(entries=entries, problems=problems, total=total)
    if isinstance(value, (list, tuple)):
        loaded = LoadedBaseline()
        for item in value:
            if isinstance(item, BaselineEntry):
                loaded.entries.append(item)
                loaded.total += 1
                continue
            try:
                loaded.entries.append(BaselineEntry.from_dict(item))
            except ValueError as exc:
                loaded.problems.append(str(exc))
            loaded.total += 1
        return loaded
    raise TypeError("unsupported baseline value: %r" % (value,))


def discover_baseline_files(roots: Sequence[str],
                            bundle_roots: Sequence[str] = ()) -> List[str]:
    """Existing baseline files in cwd, the scan roots and each bundle root."""
    candidates: List[str] = []

    def add(directory: str) -> None:
        if directory:
            candidates.append(os.path.join(directory, DEFAULT_BASELINE_NAME))

    add(os.getcwd())
    for root in roots or ():
        absolute = os.path.abspath(str(root))
        add(absolute if os.path.isdir(absolute) else os.path.dirname(absolute))
    for root in bundle_roots or ():
        add(os.path.abspath(str(root)))
    found: List[str] = []
    seen = set()
    for candidate in candidates:
        absolute = os.path.abspath(candidate)
        if absolute in seen:
            continue
        seen.add(absolute)
        if os.path.isfile(absolute):
            found.append(absolute)
    return found


def load_baseline_files(paths: Iterable[str]) -> LoadedBaseline:
    """Load auto-discovered files leniently: bad entries warn, never suppress."""
    loaded = LoadedBaseline()
    for path in paths:
        part = _load_file(path, strict=False)
        loaded.entries.extend(part.entries)
        loaded.problems.extend(
            "baseline %s: %s" % (os.path.basename(path), problem) for problem in part.problems)
        loaded.total += part.total
        loaded.files.append(path)
    return loaded


def baseline_path_for(finding: object, roots: Sequence[str] = ()) -> str:
    """Portable path identifying a finding inside the scanned tree.

    Relative to the longest matching scan root when the finding lives under
    one (so a nested bundle keeps its directory), otherwise the
    bundle-relative path the reports already use. Never absolute.
    """
    target = str(getattr(finding, "path", "") or "")
    rel = normalize_path(str(getattr(finding, "rel", "") or ""))
    if target:
        absolute = os.path.abspath(target)
        for root in sorted((str(r) for r in (roots or ())), key=len, reverse=True):
            root_abs = os.path.abspath(root)
            if absolute == root_abs:
                return os.path.basename(absolute)
            relative = os.path.relpath(absolute, root_abs)
            if relative != ".." and not relative.startswith(".." + os.sep):
                return relative.replace(os.sep, "/")
    return rel


def entry_for_finding(finding: object, roots: Sequence[str] = ()) -> BaselineEntry:
    return BaselineEntry(
        rule_id=str(getattr(finding, "rule_id", "") or getattr(
            getattr(finding, "rule", None), "id", "")),
        path=baseline_path_for(finding, roots),
        evidence_hash=str(getattr(finding, "evidence_hash", "") or ""),
    )


def dedupe_entries(entries: Iterable[BaselineEntry]) -> List[BaselineEntry]:
    seen = {}
    for entry in entries:
        if entry.rule_id and entry.path and entry.evidence_hash:
            seen.setdefault(entry.key, entry)
    return [seen[key] for key in sorted(seen)]


def entries_for_result(result: object) -> List[BaselineEntry]:
    """Entries for every finding in a result, including baselined ones.

    Including the suppressed findings is what makes a rewrite a merge
    rather than a reset: accepted findings stay accepted, stale entries
    (present in the old file, matching nothing now) drop out.
    """
    roots = list(getattr(result, "roots", []) or [])
    findings = list(getattr(result, "findings", []) or [])
    findings.extend(getattr(result, "suppressed_by_baseline", []) or [])
    return dedupe_entries(entry_for_finding(finding, roots) for finding in findings)


def write_baseline(path: str, entries: Iterable[BaselineEntry]) -> int:
    """Write entries to ``path`` (creating parent directories). Returns count."""
    clean = dedupe_entries(entries)
    absolute = os.path.abspath(path)
    parent = os.path.dirname(absolute)
    if parent:
        os.makedirs(parent, exist_ok=True)
    payload = {
        "version": BASELINE_VERSION,
        "entries": [entry.to_dict() for entry in clean],
    }
    with open(absolute, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return len(clean)


__all__ = [
    "BASELINE_VERSION",
    "DEFAULT_BASELINE_NAME",
    "BaselineEntry",
    "LoadedBaseline",
    "baseline_path_for",
    "dedupe_entries",
    "discover_baseline_files",
    "entries_for_result",
    "entry_for_finding",
    "hash_evidence",
    "load_baseline",
    "load_baseline_file",
    "load_baseline_files",
    "normalize_path",
    "read_baseline",
    "resolve_baseline_entries",
    "write_baseline",
]
