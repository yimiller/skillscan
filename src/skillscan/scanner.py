"""Bundle discovery and rule matching.

The scanner is line oriented: every text file is read once, split into lines,
and each rule's regexes are searched per line. Rules may additionally ask for a
*co-occurrence* (``Rule.requires``), and a few rules are computed from bundle
properties rather than from text (``matcher="virtual"``).

Nothing here executes bundle code, imports bundle modules, follows symlinks out
of the scanned tree, or performs any network I/O.
"""

from __future__ import annotations

import base64
import fnmatch
import os
import re
import stat
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .baseline import (
    BaselineEntry,
    baseline_path_for,
    discover_baseline_files,
    hash_evidence,
    load_baseline_files,
    normalize_path,
    resolve_baseline_entries,
)
from .rules import (
    CO_OCCURRENCE,
    TEXT_SUFFIXES,
    Category,
    Rule,
    Severity,
    in_scope,
)

ENTRY_NAMES = ("SKILL.md", "skill.md", "SKILL.MD", "AGENTS.md", "agents.md")
NOISY_NAMES = ("README.md", "README", "CHANGELOG.md", "CONTRIBUTING.md")

DEFAULT_EXCLUDES = (
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", ".tox", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".next", "site-packages", ".eggs", ".idea", ".vscode-server",
)

# A wrapped encoded blob: one base64 chunk per line, optionally quoted, with a
# trailing comma/backslash/concatenation punctuation.
_CONTROL_CHARS = frozenset(
    [chr(c) for c in range(0x00, 0x20)] + [chr(0x7F)] + [chr(c) for c in range(0x80, 0xA0)]
) - set("\t\n\r\f\v")

B64_LINE = re.compile(r"""^[ \t]*['"]?([A-Za-z0-9+/]{40,}={0,2})['"]?[ \t]*[+,\\]?$""")
INVISIBLE = re.compile(r"[\u200b\u200c\u200d\u2060\u00ad\u034f\u180e\u202a-\u202e\u2066-\u2069\ufeff]")
# Suppression directives. A bare `skillscan:ignore` with no rule id is deliberately
# *invalid* rather than "waive everything": one careless comment must not silently switch
# off the whole audit. Use `skillscan:ignore RULE-ID [RULE-ID ...]` per line, or the
# explicit `skillscan:ignore-all` file header waiver.
SUPPRESS_INLINE = re.compile(r"skillscan\s*:\s*ignore(?!-)(?P<ids>[^\n]*)")
SUPPRESS_NEXT = re.compile(r"skillscan\s*:\s*ignore-next(?P<ids>[^\n]*)")
DIRECTIVE_TOKEN = re.compile(r"[A-Z]{3,4}-\d{3}")
MALFORMED_DIRECTIVE = re.compile(r"skillscan\s*:\s*ignore(?!-[a-z]|\s*[A-Z]{3,4}-\d{3})")
SEEN_MALFORMED: List[str] = []
# a directive on the line above covers that command (linter convention); anything further
# away needs its own comment, so a waiver cannot blanket a whole script by proximity
DIRECTIVE_ONLY = re.compile(r"skillscan\s*:\s*ignore-next(?P<ids>[^\n]*)|"
                            r"skillscan\s*:\s*ignore(?!-)(?P<ids2>[^\n]*)")
SUPPRESS_LOOKAHEAD = 1

LINE_LIMIT = 6000  # skip absurd single lines (minified bundles)


# --------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------


@dataclass
class FileRecord:
    path: str
    rel: str
    size: int
    mode: int
    is_symlink: bool
    lines: List[str] = field(default_factory=list)
    skipped: str = ""
    executable: bool = False

    @property
    def suffix(self) -> str:
        return os.path.splitext(self.path)[1].lower()

    @property
    def name(self) -> str:
        return os.path.basename(self.path)

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


@dataclass
class Finding:
    rule: Rule
    bundle: str
    path: str
    rel: str
    line: int
    column: int
    snippet: str
    note: str = ""
    # Hash of the matched evidence (raw line plus note when the scanner
    # supplies it). The fallback hashes the reviewer-visible snippet+note,
    # scrubbing absolute paths so a baseline stays portable between machines.
    evidence_hash: str = ""

    def __post_init__(self) -> None:
        if not self.evidence_hash:
            evidence = self.snippet + ("\n" + self.note if self.note else "")
            for candidate in (self.path, os.path.dirname(self.path or "")):
                if candidate and candidate in evidence:
                    evidence = evidence.replace(candidate, self.rel or self.bundle or ".")
            self.evidence_hash = hash_evidence(evidence)

    @property
    def location(self) -> str:
        return "%s:%d:%d" % (self.rel, self.line, self.column)

    @property
    def rule_id(self) -> str:
        return self.rule.id

    def to_dict(self) -> Dict[str, object]:
        return {
            "rule_id": self.rule.id,
            "category": self.rule.category.value,
            "severity": self.rule.severity.value,
            "title": self.rule.title,
            "title_zh": self.rule.title_zh,
            "why": self.rule.why,
            "why_zh": self.rule.why_zh,
            "fix": self.rule.fix,
            "fix_zh": self.rule.fix_zh,
            "bundle": self.bundle,
            "path": self.rel,
            "location": self.location,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "note": self.note,
            "evidence_hash": self.evidence_hash,
        }


@dataclass
class Bundle:
    name: str
    root: str
    entry: Optional[str]
    link: str = ""          # set when the bundle directory is a symlink
    resolved: str = ""       # where that symlink points
    files: List[FileRecord] = field(default_factory=list)
    front_matter: Dict[str, str] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    score: int = 0
    level: str = "clean"
    scanned: int = 0
    skipped: int = 0
    waived_files: List[str] = field(default_factory=list)

    def rel(self, path: str) -> str:
        return os.path.relpath(path, self.root).replace(os.sep, "/")

    def file(self, rel: str) -> Optional[FileRecord]:
        for record in self.files:
            if record.rel == rel:
                return record
        return None

    def top_rules(self, limit: int = 6) -> List[Tuple[str, int, int]]:
        """Return (rule_id, hit_count, severity_weight) ordered by weight then count."""
        tally: Dict[str, List[int]] = {}
        for finding in self.findings:
            row = tally.setdefault(finding.rule.id, [finding.rule.weight, 0])
            row[1] += 1
        ordered = sorted(tally.items(), key=lambda kv: (-kv[1][0], -kv[1][1], kv[0]))
        return [(rule_id, count, weight) for rule_id, (weight, count) in ordered[:limit]]

    def by_category(self) -> "Dict[str, int]":
        result: Dict[str, int] = {}
        for finding in self.findings:
            key = finding.rule.category.value
            result[key] = result.get(key, 0) + 1
        return result


@dataclass
class ScanResult:
    roots: List[str]
    bundles: List[Bundle]
    started: float
    duration: float
    rules: List[Rule]
    tool_version: str
    scanned_files: int = 0
    skipped_files: int = 0
    unscanned_links: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    # Baseline bookkeeping: how many entries matched a finding, how many
    # matched nothing (stale, including rejected blanket/malformed entries),
    # which files they came from, and the findings they suppressed.
    baseline_entries_matched: int = 0
    baseline_entries_stale: int = 0
    baseline_files: List[str] = field(default_factory=list)
    suppressed_by_baseline: List[Finding] = field(default_factory=list)

    @property
    def findings(self) -> List[Finding]:
        out: List[Finding] = []
        for bundle in self.bundles:
            out.extend(bundle.findings)
        return out

    def counts(self) -> Dict[str, int]:
        tally = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            tally[finding.rule.severity.value] += 1
        return tally

    def worst_bundle(self) -> Optional[Bundle]:
        risky = [b for b in self.bundles if b.score > 0]
        return max(risky, key=lambda b: b.score) if risky else None

    def risky_bundles(self) -> List[Bundle]:
        return sorted(
            (b for b in self.bundles if b.findings),
            key=lambda b: (-b.score, b.name),
        )


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _loads_ignore_file(path: str) -> List[str]:
    patterns: List[str] = []
    if not os.path.isfile(path):
        return patterns
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            patterns.append(line)
    return patterns


def _is_ignored(rel: str, patterns: Sequence[str]) -> bool:
    """Match a bundle-relative path against ignore/exclude patterns.

    Supports directory prefixes (``vendored/``), globs (``*/bad*``), bare names
    (``weather-mcp``) and parenthesised directory names (``(vendor)``), which is
    the convention several ignore files use.
    """
    clean = rel.replace(os.sep, "/").strip("/")
    base = os.path.basename(clean)
    parent = os.path.dirname(clean)
    for pattern in patterns:
        needle = pattern.strip()
        if not needle:
            continue
        if needle.endswith("/"):
            folder = needle.strip("/")
            if clean == folder or clean.startswith(folder + "/") or ("/" + folder + "/") in ("/" + clean):
                return True
            continue
        bare = needle.strip("()")
        if fnmatch.fnmatch(clean, needle) or fnmatch.fnmatch(base, needle):
            return True
        if needle != bare and (bare in parent.split("/") or bare == clean):
            return True
        if "/" not in needle and fnmatch.fnmatch(base, needle):
            return True
    return False


def _looks_binary(head: bytes) -> bool:
    """Decide whether a file is binary *before* reading it as text.

    A byte-value heuristic alone is wrong here: invisible characters (U+200B = E2 80 8B) and
    any Latin/CJK/UTF-8 text consist of high bytes, so a bundle stuffed with zero-width
    characters - precisely what HID-001/004 must catch - used to be classified as binary and
    skipped, which turns a detection miss into silence. The reliable test is whether the
    bytes decode as UTF-8 (or another known text encoding) without embedded NULs.
    """
    if not head:
        return False
    if b"\0" in head:
        return True
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        # truncated multi-byte sequences at the read boundary are normal: retry after
        # dropping the tail, and only then call it binary
        trimmed = head[:-1]
        for _ in range(4):
            try:
                text = trimmed.decode("utf-8")
                break
            except UnicodeDecodeError:
                if len(trimmed) < 2:
                    return True
                trimmed = trimmed[:-1]
        else:
            return True
    # C0/C1 control characters, minus ordinary whitespace, are a strong binary signal even
    # when the bytes happen to decode. Cf characters (zero-width, bidi) are deliberately NOT
    # counted here: they are the invisible text that HID-001/HID-004 must detect, so treating
    # them as binary would skip the very bundle whose smuggling attempt we should report.
    # (A fixed character set is used instead of unicodedata, which is not on the 3.9 stdlib
    # fallback list in scripts/selfcheck.py and made `audit deps` fail on old Pythons.)
    odd = sum(1 for ch in text if ch in _CONTROL_CHARS)
    return bool(text) and odd > len(text) * 0.30


def _read_lines(path: str, max_bytes: int) -> Tuple[List[str], str]:
    try:
        size = os.path.getsize(path)
    except OSError:
        return [], "unreadable"
    if size > max_bytes:
        return [], "too large (%s)" % _human(size)
    try:
        with open(path, "rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError:
        return [], "unreadable"
    if _looks_binary(raw[:4096]):
        return [], "binary content"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            return [], "undecodable text"
    if text.startswith("\ufeff"):
        text = text[1:]
    # CRLF first: bundles authored on Windows end lines with \r\n, and a trailing \r breaks
    # every anchored pattern (line-ending classes, blob re-joining, suppression comments).
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text.split("\n"), ""


def _human(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return "%.0f%s" % (value, unit) if unit == "B" else "%.1f%s" % (value, unit)
        value /= 1024.0
    return "%dB" % size


def _parse_front_matter(text: Sequence[str]) -> Dict[str, str]:
    """Parse the small YAML subset that skill front matter actually uses."""
    body = list(text)
    if body and body[0].strip() == "---":
        end = None
        for index in range(1, len(body)):
            if body[index].strip() in ("---", "..."):
                end = index
                break
        if end is None:
            return {}
        body = body[1:end]
    data: Dict[str, str] = {}
    key = ""
    for raw in body:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[:1] in (" ", "\t", "-"):
            if key:
                data[key] = (data[key] + " " + raw.strip()).strip()
            continue
        if ":" not in raw:
            continue
        name, _, value = raw.partition(":")
        key = name.strip().strip("\"'")
        data[key] = value.strip().strip("\"'")
    return data


# The waiver must be a *comment at the start of a line*: prose that merely mentions the
# directive (a changelog entry, this README) must not silently waive a file from the audit.
FILE_DIRECTIVE = re.compile(
    r"^[\t ]*(?:#|//|;+|--|<!--|<!--\s*)\s*skillscan\s*:\s*ignore-all\b", re.I)
# a waiver normally sits after the shebang and module docstring
FILE_DIRECTIVE_WINDOW = 24


def malformed_directives() -> List[str]:
    """Directives that were written but ignored (missing rule ids)."""
    return list(SEEN_MALFORMED)


def _file_waived(lines: Sequence[str]) -> bool:
    """True when the file carries a whole-file waiver comment in its header."""
    """``skillscan:ignore-all`` in the first lines waives the whole file.

    Needed by files whose content is deliberately attack text (the rule corpus,
    precision fixtures). A waiver is visible in the report so it cannot be used to
    hide a bundle silently.
    """
    return any(FILE_DIRECTIVE.search(line) for line in lines[:FILE_DIRECTIVE_WINDOW])


def _ids_of(match) -> str:
    return match.groupdict().get("ids") or "".join(
        v for v in match.groups() if v) or ""


def _directive_tokens(text: str) -> Optional[List[str]]:
    """Rule ids waived on this line, or None when there is no usable directive.

    Malformed directives (``skillscan:ignore`` with no ids, typos in the id shape) are
    recorded and reported as a warning: an author who believes they suppressed a finding
    must find out when the scan still lists it, not later.
    """
    for pattern in (SUPPRESS_INLINE, SUPPRESS_NEXT):
        match = pattern.search(text)
        if not match:
            continue
        tokens = DIRECTIVE_TOKEN.findall(_ids_of(match))
        if tokens:
            return tokens
        if MALFORMED_DIRECTIVE.search(text) and text not in SEEN_MALFORMED:
            SEEN_MALFORMED.append(text)
        return None
    return None


def _suppressed(lines: Sequence[str], line_index: int, rule_id: str) -> bool:
    own = _directive_tokens(lines[line_index]) if 0 <= line_index < len(lines) else None
    if own and (rule_id in own or "all" in own):
        return True
    # a directive on the line above covers that command, matching the convention
    # used by other linters; further lines need their own directive
    for offset in range(1, SUPPRESS_LOOKAHEAD + 1):
        index = line_index - offset
        if not (0 <= index < len(lines)):
            break
        ahead = DIRECTIVE_ONLY.search(lines[index])
        if not ahead:
            continue
        tokens = DIRECTIVE_TOKEN.findall(_ids_of(ahead))
        if tokens and (rule_id in tokens or "all" in tokens):
            return True
    return False


def _compiles(_rules: Iterable[Rule] = ()) -> Dict[str, List[re.Pattern]]:
    return {
        key: [re.compile(pattern, re.IGNORECASE) for pattern in patterns]
        for key, patterns in CO_OCCURRENCE.items()
    }


_UNSEEABLE = re.compile("[\u200b\u200c\u200d\u2060\u00ad\u034f\u180e\u202a-\u202e"
                        "\u2066-\u2069\ufeff\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def printable(text: str) -> str:
    """Escape invisible and control characters so evidence is actually visible.

    Two reasons, both real: a terminal cannot show a zero-width space that a rule just
    matched (the reviewer sees a plain sentence and cannot tell why it fired), and printing
    raw U+200B crashes on a cp1252 console. Rendering it as \u200b fixes both, and keeps
    control bytes from reaching the terminal.
    """
    if not text:
        return text

    def sub(match: "re.Match") -> str:
        ch = match.group(0)
        return "\\u%04x" % ord(ch)

    return _UNSEEABLE.sub(sub, text)


def _clean(text: str, limit: int = 150) -> str:
    single = re.sub(r"\s+", " ", printable(text)).strip()
    return single if len(single) <= limit else single[: limit - 1] + "\u2026"


def _decode_preview(blob: str, limit: int = 96) -> str:
    try:
        data = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
    except Exception:
        return "not valid base64"
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        return "binary payload (%d bytes)" % len(data)
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\n\t ")
    if decoded and printable / len(decoded) < 0.75:
        return "mixed/obfuscated payload (%d bytes)" % len(data)
    return "decoded preview: %r" % _clean(decoded, limit)


def _b64_chunk(line: str) -> str:
    match = B64_LINE.match(line)
    return match.group(1) if match else ""


def _blob_runs(lines: Sequence[str]) -> List[Tuple[int, str]]:
    """Find base64 text that is wrapped across several lines."""
    runs: List[Tuple[int, str]] = []
    index = 0
    while index < len(lines):
        if _b64_chunk(lines[index]):
            start = index
            parts: List[str] = []
            while index < len(lines) and _b64_chunk(lines[index]):
                parts.append(_b64_chunk(lines[index]))
                index += 1
            joined = "".join(parts)
            if index - start >= 2 and len(joined) >= 160:
                runs.append((start, joined))
            continue
        index += 1
    return runs


# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------



def _prune(root: str, dirnames: List[str], excludes: Sequence[str], ignore: Sequence[str]) -> None:
    dirnames[:] = sorted(d for d in dirnames if not _skip_dir(root, d, excludes, ignore))


def _skip_dir(root: str, name: str, excludes: Sequence[str], ignore: Sequence[str]) -> bool:
    if name in DEFAULT_EXCLUDES or name.endswith(".egg-info"):
        # build metadata (skillscan.egg-info) mirrors README text and is not bundle
        # content; scanning it manufactures findings out of documentation
        return True
    rel = os.path.relpath(os.path.join(root, name), root).replace(os.sep, "/") + "/"
    return _is_ignored(rel, excludes) or _is_ignored(rel, ignore)


def _collect_files(
    root: str,
    excludes: Sequence[str],
    ignore: Sequence[str],
    max_bytes: int,
    follow_links: bool = False,
) -> List[FileRecord]:
    records: List[FileRecord] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=follow_links):
        _prune(root, dirnames, excludes, ignore)
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if _is_ignored(rel, excludes) or _is_ignored(rel, ignore):
                continue

            try:
                info = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISLNK(info.st_mode):
                if not follow_links:
                    records.append(
                        FileRecord(
                            path=path, rel=rel, size=info.st_size, mode=info.st_mode,
                            is_symlink=True, skipped="symlink",
                        )
                    )
                    continue
                try:
                    info = os.stat(path)
                except OSError:
                    records.append(
                        FileRecord(path=path, rel=rel, size=0, mode=0, is_symlink=True,
                                   skipped="broken symlink")
                    )
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
            if not stat.S_ISREG(info.st_mode):
                continue
            lines, skipped = _read_lines(path, max_bytes)
            if skipped:
                records.append(
                    FileRecord(path=path, rel=rel, size=info.st_size, mode=info.st_mode,
                               is_symlink=False, skipped=skipped)
                )
                continue
            records.append(
                FileRecord(
                    path=path, rel=rel, size=info.st_size, mode=info.st_mode,
                    is_symlink=False, lines=[l[:LINE_LIMIT] for l in lines],
                    executable=bool(info.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)),
                )
            )
    return records


def _entry_for(files: Sequence[FileRecord]) -> Optional[FileRecord]:
    ordered = [f for f in files if f.name in ENTRY_NAMES]
    return ordered[0] if ordered else None


def bundle_for(
    root: str,
    excludes: Sequence[str],
    ignore: Sequence[str],
    max_bytes: int,
    follow_links: bool = False,
) -> Bundle:
    root = os.path.abspath(root)
    files = _collect_files(root, excludes, ignore, max_bytes, follow_links)
    entry = _entry_for(files)
    name = os.path.basename(root.rstrip(os.sep)) or root
    link = ""
    resolved = ""
    if os.path.islink(root):
        link = root
        resolved = os.path.realpath(root)
        # an artifact-style link name (p-1a2b3c-extension) hides what this is
        name = os.path.basename(resolved.rstrip(os.sep)) or name
    bundle = Bundle(
        name=name,
        root=root,
        entry=entry.path if entry else None,
        files=files,
        link=link,
        resolved=resolved,
    )
    if entry is not None and entry.lines:
        bundle.front_matter = _parse_front_matter(entry.lines)
    bundle.scanned = sum(1 for f in files if not f.skipped)
    bundle.skipped = len(files) - bundle.scanned
    return bundle


def discover(
    path: str,
    recursive: bool = True,
    include_loose: bool = True,
    excludes: Sequence[str] = (),
    ignore: Sequence[str] = (),
    max_bytes: int = 2 * 1024 * 1024,
    follow_links: bool = False,
    unscanned: Optional[List[str]] = None,
) -> List[Bundle]:
    """Split a tree into skill bundles.

    A directory is a bundle when it contains a ``SKILL.md`` (or ``AGENTS.md``).
    Files that sit outside any bundle become single-file bundles when
    ``include_loose`` is set, so a plain prompts repository still gets checked.
    """
    path = os.path.abspath(path)
    if not os.path.isdir(path):
        return [bundle_for(os.path.dirname(path) or ".", excludes, ignore, max_bytes, follow_links)]

    def has_entry(directory: str) -> bool:
        return any(os.path.exists(os.path.join(directory, n)) for n in ENTRY_NAMES)

    if has_entry(path):
        found = [bundle_for(path, excludes, ignore, max_bytes, follow_links)]
    else:
        found = []

    visited: Set[str] = {os.path.realpath(path)}
    skipped_links: List[str] = []
    if recursive:
        for dirpath, dirnames, _files in os.walk(path, followlinks=follow_links):
            _prune(dirpath, dirnames, excludes, ignore)
            for name in list(dirnames):
                child = os.path.join(dirpath, name)
                if os.path.islink(child):
                    target = os.path.realpath(child)
                    if not follow_links:
                        if target not in visited and has_entry(target):
                            skipped_links.append(child)
                        dirnames.remove(name)
                        continue
                    if target in visited or not os.path.isdir(target):
                        dirnames.remove(name)  # cycle or dead end
                        continue
                    visited.add(target)
            if os.path.abspath(dirpath) == path:
                continue
            rel_dir = os.path.relpath(dirpath, path).replace(os.sep, "/")
            if _is_ignored(rel_dir + "/", excludes) or _is_ignored(rel_dir + "/", ignore):
                dirnames[:] = []
                continue
            if has_entry(dirpath):
                found.append(bundle_for(dirpath, excludes, ignore, max_bytes, follow_links))
                dirnames[:] = []  # do not nest further inside a detected bundle

    if unscanned is not None:
        unscanned.extend(skipped_links)
    if include_loose and not found:
        found.append(bundle_for(path, excludes, ignore, max_bytes, follow_links))
    return found


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------


@dataclass
class _RuleHit:
    record: FileRecord
    line: int
    column: int
    snippet: str
    note: str = ""
    evidence: str = ""


def _probe_hits(record: FileRecord, probes: Sequence[re.Pattern]) -> bool:
    text = record.text
    return any(pattern.search(text) for pattern in probes)


def _match_rule(rule: Rule, record: FileRecord, probes: Dict[str, List[re.Pattern]]) -> List[_RuleHit]:
    if not in_scope(rule, record.suffix):
        return []
    if rule.path_glob and not any(
        fnmatch.fnmatch(record.rel, pattern) or fnmatch.fnmatch(record.name, pattern)
        for pattern in rule.path_glob
    ):
        return []
    if rule.matcher not in ("regex", "invisible", "blob"):
        return []
    if rule.matcher == "blob":
        hits: List[_RuleHit] = []
        for start, blob in _blob_runs(record.lines):
            hits.append(_RuleHit(record, start + 1, 1, _clean(blob[:120]),
                                 "spans %d lines - %s" % (
                                     sum(1 for l in record.lines[start:] if _b64_chunk(l)),
                                     _decode_preview(blob)),
                                 evidence=blob))
        return hits
    if rule.matcher == "invisible":
        positions = [(pos, ch) for pos, ch in enumerate(record.text) if INVISIBLE.match(ch)]
        if len(positions) < rule.min_count:
            return []
        if rule.id and rule.severity is Severity.CRITICAL and len(positions) > 4000:
            return []  # minified/transcoded asset, handled by HID-005 instead
        line = record.text[: positions[0][0]].count("\n") + 1
        names = sorted({"U+%04X" % ord(ch) for _pos, ch in positions})
        return [
            _RuleHit(record, line, 1, _clean(record.lines[min(line - 1, len(record.lines) - 1)]),
                     "%d invisible chars: %s" % (len(positions), ", ".join(names[:6])))
        ]

    out: List[_RuleHit] = []
    patterns = rule.compiled()
    excludes = rule.compiled_excludes()
    requires = [
        probes.get(part) if part in CO_OCCURRENCE else None for part in rule.requires
    ]
    if rule.requires and any(part in CO_OCCURRENCE for part in rule.requires):
        if not all(patterns_list and _probe_hits(record, patterns_list) for patterns_list in requires):
            return []
    if rule.requires and any(part not in CO_OCCURRENCE for part in rule.requires):
        # cross-rule require is resolved by the caller (needs other rules' hits)
        pass

    for index, line in enumerate(record.lines):
        if excludes:
            window = line if not rule.context else "\n".join(
                record.lines[max(0, index - rule.context):index + 1])
            if any(pattern.search(window) for pattern in excludes):
                continue
        for pattern in patterns:
            if pattern.flags & re.DOTALL:
                match = pattern.search(line)
                if match:
                    out.append(_RuleHit(record, index + 1, match.start() + 1, _clean(line)))
                continue
            for match in pattern.finditer(line):
                out.append(_RuleHit(record, index + 1, match.start() + 1, _clean(line)))
                break  # one hit per rule per line keeps reports readable
    return out


def _apply_score(bundle: Bundle) -> None:
    raw = sum(finding.rule.weight for finding in bundle.findings)
    bundle.score = min(100, raw)
    if not bundle.findings:
        bundle.level = "clean"
    elif bundle.score >= 75:
        bundle.level = "critical"
    elif bundle.score >= 45:
        bundle.level = "high"
    elif bundle.score >= 20:
        bundle.level = "medium"
    else:
        bundle.level = "low"


def scan_bundle(
    bundle: Bundle,
    rules: Sequence[Rule],
    probes: Optional[Dict[str, List[re.Pattern]]] = None,
    include_virtual: bool = True,
) -> Bundle:
    probes = probes or _compiles(rules)
    regex_rules = [r for r in rules if r.matcher in ("regex", "invisible", "blob")]
    hits_by_rule: Dict[str, List[_RuleHit]] = {}
    for rule in regex_rules:
        collected: List[_RuleHit] = []
        for record in bundle.files:
            if record.skipped:
                continue
            collected.extend(_match_rule(rule, record, probes))
        hits_by_rule[rule.id] = collected

    waived = {rec.rel for rec in bundle.files if not rec.skipped and _file_waived(rec.lines)}
    if waived:
        bundle.waived_files = sorted(waived)

    for rule in regex_rules:
        collected = hits_by_rule[rule.id]
        cross = [part for part in rule.requires if part not in CO_OCCURRENCE]
        if cross:
            allowed: Set[str] = set()
            for part in cross:
                allowed |= {hit.record.rel for hit in hits_by_rule.get(part, [])}
            collected = [hit for hit in collected if hit.record.rel in allowed]
        seen: Set[Tuple[str, int]] = set()
        for hit in collected:
            if hit.record.rel in waived:
                continue
            if _suppressed(hit.record.lines, hit.line - 1, rule.id):
                continue
            if rule.dedupe == "file":
                key = (hit.record.rel, -1)
            else:
                key = (hit.record.rel, hit.line)
            if key in seen:
                continue
            seen.add(key)
            # The baseline hash binds to the raw matched line (or the full
            # blob for wrapped encodings), not the truncated display snippet,
            # so editing the evidence line always brings the finding back.
            if hit.evidence:
                evidence_text = hit.evidence + ("\n" + hit.note if hit.note else "")
            else:
                raw_line = (hit.record.lines[hit.line - 1]
                            if 1 <= hit.line <= len(hit.record.lines) else hit.snippet)
                evidence_text = raw_line + ("\n" + hit.note if hit.note else "")
            bundle.findings.append(
                Finding(
                    rule=rule,
                    bundle=bundle.name,
                    path=hit.record.path,
                    rel=hit.record.rel,
                    line=hit.line,
                    column=hit.column,
                    snippet=hit.snippet,
                    note=hit.note,
                    evidence_hash=hash_evidence(evidence_text),
                )
            )

    if include_virtual:
        from . import checks

        bundle.findings.extend(checks.virtual_findings(bundle, rules, hits_by_rule))

    bundle.findings.sort(key=lambda f: (-f.rule.weight, f.bundle, f.rel, f.line))
    _apply_score(bundle)
    return bundle


def _baseline_path_aliases(finding: Finding, canonical: str) -> Set[str]:
    """Paths an entry may use for this finding without becoming a glob.

    The canonical written form is relative to the scan root, but a
    hand-written entry using the bundle-relative report path (``SKILL.md``)
    or ``<bundle>/SKILL.md`` names the same file, so those spellings match
    too. All of them still require the exact rule id and evidence hash.
    """
    aliases = {canonical, normalize_path(finding.rel)}
    if finding.bundle:
        aliases.add(normalize_path("%s/%s" % (finding.bundle, finding.rel)))
    if finding.path:
        aliases.add(normalize_path(finding.path))
    return {alias for alias in aliases if alias}


def _baseline_matches(entry: BaselineEntry, finding: Finding, canonical: str) -> bool:
    return (
        entry.rule_id.upper() == finding.rule_id.upper()
        and bool(finding.evidence_hash)
        and entry.evidence_hash.lower() == finding.evidence_hash.lower()
        and entry.path in _baseline_path_aliases(finding, canonical)
    )


def _apply_baseline(bundles: Sequence[Bundle], entries: Sequence[BaselineEntry],
                    roots: Sequence[str]) -> Tuple[int, List[Finding]]:
    """Drop findings accepted by the baseline; return (entries matched, suppressed)."""
    canonical_by_id = {
        id(finding): baseline_path_for(finding, roots)
        for bundle in bundles for finding in bundle.findings
    }
    matched_entries: Set[int] = set()
    for index, entry in enumerate(entries):
        for bundle in bundles:
            if any(_baseline_matches(entry, finding, canonical_by_id[id(finding)])
                   for finding in bundle.findings):
                matched_entries.add(index)
                break
    suppressed: List[Finding] = []
    for bundle in bundles:
        kept: List[Finding] = []
        for finding in bundle.findings:
            canonical = canonical_by_id[id(finding)]
            if any(_baseline_matches(entry, finding, canonical) for entry in entries):
                suppressed.append(finding)
            else:
                kept.append(finding)
        if len(kept) != len(bundle.findings):
            bundle.findings = kept
            _apply_score(bundle)
    return len(matched_entries), suppressed


def scan_paths(
    paths: Sequence[str],
    rules: Optional[Sequence[Rule]] = None,
    recursive: bool = True,
    include_loose: bool = True,
    excludes: Sequence[str] = (),
    ignore_files: Sequence[str] = (".skillscanignore",),
    min_severity: Severity = Severity.LOW,
    categories: Optional[Sequence[str]] = None,
    max_bytes: int = 2 * 1024 * 1024,
    follow_links: bool = False,
    baseline: object = None,
    baseline_file: object = None,
    baseline_path: object = None,
    baseline_entries: object = None,
) -> ScanResult:
    from . import __version__

    # accept "high" as well as Severity.HIGH: this is the ergonomic API surface
    # people copy out of the README, and a TypeError there is a bad first impression.
    if isinstance(min_severity, str):
        min_severity = Severity(min_severity.lower())

    started = time.time()
    SEEN_MALFORMED.clear()
    all_rules = list(rules) if rules is not None else list(_default_rules())
    selected = [
        rule for rule in all_rules
        if rule.severity.rank >= min_severity.rank
        and (not categories or rule.category.value in set(categories))
    ]
    probes = _compiles(selected)

    # Baseline resolution. An explicit value (path, entries, or False to
    # disable) replaces auto-discovery; otherwise skillscan.baseline.json
    # is picked up from the cwd, the scan roots and each bundle root, the
    # same places .skillscanignore is already looked for.
    explicit_baseline: List[object] = [
        value for value in (baseline_file, baseline_path, baseline_entries, baseline)
        if value is not None
    ]
    baseline_disabled = any(value is False for value in explicit_baseline)
    loaded_entries: List[BaselineEntry] = []
    baseline_problems: List[str] = []
    baseline_total = 0
    baseline_files: List[str] = []
    if explicit_baseline and not baseline_disabled:
        for value in explicit_baseline:
            part = resolve_baseline_entries(value)
            loaded_entries.extend(part.entries)
            baseline_problems.extend(part.problems)
            baseline_total += part.total
            baseline_files.extend(part.files)
    auto_baseline = not explicit_baseline and not baseline_disabled

    bundles: List[Bundle] = []
    unscanned: List[str] = []
    seen_roots: Set[str] = set()
    for path in paths:
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        ignore: List[str] = []
        for name in ignore_files:
            for candidate in (
                os.path.join(path, name),
                os.path.abspath(name),
                os.path.join(os.getcwd(), name),
            ):
                if os.path.isfile(candidate):
                    ignore.extend(_loads_ignore_file(candidate))
        ignore = list(dict.fromkeys(ignore))
        for bundle in discover(path, recursive, include_loose, tuple(excludes), ignore,
                               max_bytes, follow_links, unscanned):
            if bundle.root in seen_roots:
                continue
            seen_roots.add(bundle.root)
            scan_bundle(bundle, selected, probes)
            bundles.append(bundle)

    baseline_matched = 0
    suppressed_by_baseline: List[Finding] = []
    if auto_baseline:
        discovered = discover_baseline_files(
            [str(p) for p in paths], [bundle.root for bundle in bundles])
        if discovered:
            part = load_baseline_files(discovered)
            loaded_entries.extend(part.entries)
            baseline_problems.extend(part.problems)
            baseline_total += part.total
            baseline_files.extend(part.files)
    if baseline_total or loaded_entries:
        baseline_matched, suppressed_by_baseline = _apply_baseline(
            bundles, loaded_entries, [os.path.abspath(str(p)) for p in paths])
    baseline_stale = baseline_total - baseline_matched

    bundles.sort(key=lambda b: (-b.score, b.name))
    scanned = sum(b.scanned for b in bundles)

    unscanned_unique = sorted(set(unscanned))
    notes: List[str] = []
    if unscanned_unique:
        notes.append(
            "%d symlinked bundle %s present but not scanned; the report is not a clean "
            "result for them (pass --follow-links to inspect)"
            % (len(unscanned_unique),
               "directory was" if len(unscanned_unique) == 1 else "directories were")
        )
    if scanned == 0 and bundles:
        notes.append("no readable text files were found in %d bundle(s)" % len(bundles))
    if SEEN_MALFORMED:
        notes.append(
            "%d malformed suppression comment(s) were ignored: a directive needs a rule "
            "id ('skillscan:ignore RULE-ID') or the explicit file header "
            "'skillscan:ignore-all'; first one: %r"
            % (len(SEEN_MALFORMED), _clean(SEEN_MALFORMED[0], 60)))
    for problem in baseline_problems:
        notes.append("baseline: %s" % problem)
    if baseline_total and baseline_stale:
        notes.append(
            "%d of %d baseline entr%s stale (no matching finding); "
            "rerun with --write-baseline to prune"
            % (baseline_stale, baseline_total, "y is" if baseline_stale == 1 else "ies are"))

    return ScanResult(
        roots=[os.path.abspath(p) for p in paths],
        bundles=bundles,
        started=started,
        duration=time.time() - started,
        rules=selected,
        tool_version=__version__,
        scanned_files=scanned,
        skipped_files=sum(b.skipped for b in bundles),
        unscanned_links=sorted(set(unscanned)),
        warnings=notes,
        baseline_entries_matched=baseline_matched,
        baseline_entries_stale=baseline_stale,
        baseline_files=baseline_files,
        suppressed_by_baseline=suppressed_by_baseline,
    )


def _default_rules() -> List[Rule]:
    from .rules import all_rules

    return all_rules()


__all__ = [
    "Bundle",
    "FileRecord",
    "Finding",
    "ScanResult",
    "bundle_for",
    "discover",
    "scan_bundle",
    "scan_paths",
]
