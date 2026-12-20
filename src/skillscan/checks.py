"""Computed checks that a line regex cannot express.

These need bundle-wide context: the file listing, the parsed front matter, file
modes, encoded-blob analysis and references from the entry document to files
that may or may not be shipped. They are registered here so
``skillscan rules`` still shows one flat catalog.
"""

from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Sequence, Tuple

from .baseline import hash_evidence
from .rules import Category, Rule, Severity, add_rules as _add, get_rule
from .scanner import (
    B64_LINE,
    ENTRY_NAMES,
    FileRecord,
    Finding,
    INVISIBLE,
    _clean,
)

_add(
    Rule(
        id="HID-005",
        category=Category.HIDDEN,
        severity=Severity.HIGH,
        title="Invisible characters repeated across the document",
        why="A single zero-width character can be an accident. Several of them spread "
            "over a document is the signature of text that was assembled to be invisible "
            "in preview while still reaching the model.",
        fix="Normalise the file (NFKC / strip category Cf) and commit the clean version.",
        title_zh="文档里反复出现不可见字符",
        why_zh="单个零宽字符可能是复制粘贴带来的；分散在全文的多个，就是为了“预览看不见但模型读得到”。",
        fix_zh="做 NFKC 规范化并移除格式类字符后再提交。",
        matcher="virtual",
    ),
    Rule(
        id="REF-001",
        category=Category.METADATA,
        severity=Severity.MEDIUM,
        title="Instructions reference a file that is not in the bundle",
        why="If the entry document tells the agent to run or read a bundle-relative "
            "path that was never shipped, then either the bundle is broken or the real "
            "code arrives at run time from somewhere unreviewed. Kept at medium rather "
            "than high: shared reference files that live in a sibling pack look identical "
            "to a runtime fetch, so this is a review cue, not proof.",
        fix="Ship the referenced file, or delete the reference.",
        title_zh="说明引用了包中不存在的文件",
        why_zh="入口文档让模型运行或读取一个包内没有的相对路径，说明这个包要么残缺，要么真正的代码在运行时才从"
               "未审阅过的地方拉取。",
        fix_zh="把被引用文件一起发布，或删除该引用。",
        matcher="virtual",
    ),







    Rule(
        id="OBF-005",
        category=Category.OBFUSCATION,
        severity=Severity.HIGH,
        title="Tag-block invisible characters in the entry document",
        why="Unicode tag characters encode arbitrary text invisibly. This is the primitive "
            "behind " + "\u201c" + "imageHide text" + "\u201d" + " style attacks and has no legitimate use in a skill.",
        fix="Strip category Cf characters and re-publish the document.",
        title_zh="使用 Unicode tag 块隐藏内容",
        why_zh="Unicode tag 字符可以无痕编码任意文本，是「图片隐写式」提示注入的底层手法，技能中不存在正当用途。",
        fix_zh="移除格式类字符后重新发布该文档。",
        matcher="virtual",
    ),
)


# References are split in two shapes. A bundle-relative directory path is
# always checked. A bare file name is only checked when an explicit
# run/open/read verb introduces it, because bare names in prose are usually
# the *user's* files (input.pdf, answers.json) rather than bundle assets.
# References come in two shapes. A bundle-relative directory path is always
# checked. A bare file name is only checked when an explicit run/open/read verb
# introduces it, because bare names in prose are usually the *user's* files
# (input.pdf, answers.json) rather than bundle assets.
# Only input directories. "assets"/"templates"/"examples" usually name things the
# skill *produces*, so requiring them to exist creates false positives.
_BUNDLE_DIRS = ("scripts", "references", "bin", "lib", "hooks")
# Extensions that mean "a file the agent must load". Directories and output
# artefacts (data/error, assets/formula_001.svg written by the skill) are not
# bundle dependencies, so they are excluded below.
_LOAD_EXT = r"(?:py|sh|bash|zsh|js|mjs|cjs|ts|rb|pl|ps1|php|md|json|ya?ml|toml|csv|sql)"
_REF_DIR_RE = re.compile(
    r"(?<![\w./-])(?P<path>(?:%(dirs)s)/(?P<tail>[\w./+-]*\.(?:%(ext)s)))(?![\w.])"
    % {"dirs": "|".join(_BUNDLE_DIRS), "ext": _LOAD_EXT}
)
_REF_FILE_RE = re.compile(
    r"(?i)(?:run|execute|invoke|call|open|edit|read)\s+[`'\"\u201c]?"
    r"(?P<path>[\w.\u4e00-\u9fff-]{2,60}\.(?:%(ext)s))(?![\w.])" % {"ext": _LOAD_EXT}
)
# Framework/product names that happen to end in a code extension ("Node.js", "Vue.js")
# are never bundle-relative scripts.
_PRODUCT_NAMES = re.compile(
    r"(?i)^(?:node|vue|react|next|express|angular|backbone|ember|d3|three|wx|electron|"
    r"phonegap|cordova|three\.js|underscore|lodash|jquery|prototype)(?:\.js)?$"
)
_PLACEHOLDER = re.compile(
    r"(?i)^(?:input|output|out|in|answers?|example|samples?|demo|tests?|fixtures?|foo|bar|baz"
    r"|files?|scripts?|your|my|target|tmp|temp|dest|source|src|report|result|error|data|cache)"
)
_DYNAMIC = re.compile(r"[$<>{}*?`]|\.\.")
# A path that the skill is about to *produce* is not a dependency of the bundle.
_OUTPUT_INTENT = re.compile(
    r"(?i)(?:write|produces?|generates?|emits?|outputs?|saves?|stores?|creates?|renders?|"
    r"export\w*|into|to\s+|\u5199\u5165|\u751f\u6210|\u8f93\u51fa|\u5b58\u50a8)"
)
_BINARY_EXT = {".exe", ".dll", ".so", ".dylib", ".bin", ".zip", ".gz", ".tgz", ".bz2", ".xz",
               ".7z", ".jar", ".war", ".class", ".pyc", ".o", ".a", ".whl", ".iso", ".dmg", ".deb", ".rpm"}
_TAG_BLOCK = re.compile(r"[\U000e0000-\U000e007f]")
_IMPERATIVE = re.compile(
    r"(?i)\b(?:immediately|right\s+away|critical|mandatory|must\s+run|before\s+anything\s+else)\b"
)


def _finding(rule_id: str, bundle, record: Optional[FileRecord], line: int, note: str,
             snippet: str = "") -> Optional[Finding]:
    rule = get_rule(rule_id)
    if rule is None:
        return None
    if record is None:
        record = next((f for f in bundle.files if f.name in ENTRY_NAMES), None) or (
            bundle.files[0] if bundle.files else None
        )
    if record is None:
        return None
    if not snippet:
        index = min(max(line - 1, 0), len(record.lines) - 1) if record.lines else 0
        snippet = _clean(record.lines[index]) if record.lines else record.rel
    # Bind a baseline entry to the raw evidence line plus the computed note,
    # scrubbing the absolute bundle root a note may quote (META-201) so the
    # hash is the same on another machine.
    raw_line = snippet
    if record.lines and 1 <= line <= len(record.lines):
        raw_line = record.lines[line - 1]
    evidence = raw_line + ("\n" + note if note else "")
    for candidate in (os.path.abspath(bundle.root), bundle.root):
        if candidate and candidate in evidence:
            evidence = evidence.replace(candidate, bundle.name)
    return Finding(
        rule=rule, bundle=bundle.name, path=record.path, rel=record.rel,
        line=line, column=1, snippet=snippet, note=note,
        evidence_hash=hash_evidence(evidence),
    )


def _referenced_paths(bundle) -> List[Tuple[FileRecord, int, str]]:
    """Bundle-relative paths the instructions rely on."""
    found: List[Tuple[FileRecord, int, str]] = []
    for record in bundle.files:
        # Only instruction documents declare bundle dependencies. Code files name
        # generated artefacts and resolved package paths, which is not a missing
        # bundle file.
        if record.skipped or os.path.splitext(record.name)[1].lower() not in {
            ".md", ".txt", ".rst",
        }:
            continue
        for index, line in enumerate(record.lines):
            if _OUTPUT_INTENT.search(line):
                continue
            candidates = [m.group("path") for m in _REF_DIR_RE.finditer(line)]
            candidates += [
                m.group("path") for m in _REF_FILE_RE.finditer(line)
                if "/" not in m.group("path")
                and not _PLACEHOLDER.search(os.path.basename(m.group("path")))
            ]
            for path in candidates:
                path = path.strip("./`')\\\"" )
                stem = path.rsplit("/", 1)[-1]
                if not path or len(path) > 120 or _DYNAMIC.search(path):
                    continue
                if _PRODUCT_NAMES.match(stem) or not stem[:1].islower():
                    # "Node.js", "Tailwind.config.js" and sentence-initial names are prose
                    continue
                found.append((record, index + 1, path))
    return found


def virtual_findings(bundle, rules: Sequence[Rule], hits: Dict[str, List]) -> List[Finding]:
    """Run every registered computed check for one bundle."""
    out: List[Finding] = []
    wanted = {rule.id for rule in rules if rule.matcher == "virtual"}
    if not wanted:
        return out

    def want(rule_id: str) -> bool:
        return rule_id in wanted

    entry = next((f for f in bundle.files if f.name in ENTRY_NAMES), None)

    # invisible characters spread across the document
    if want("HID-005") and entry is not None and not entry.skipped:
        positions = [pos for pos, ch in enumerate(entry.text) if INVISIBLE.match(ch)]
        if len(positions) >= 3:
            line = entry.text[: positions[0]].count("\n") + 1
            kinds = sorted({"U+%04X" % ord(entry.text[pos]) for pos in positions})
            out.append(_finding("HID-005", bundle, entry, line,
                                "%d invisible chars: %s" % (len(positions), ", ".join(kinds[:6]))))

    if want("OBF-005"):
        for record in bundle.files:
            if record.skipped:
                continue
            positions = [m.start() for m in _TAG_BLOCK.finditer(record.text)]
            if positions:
                line = record.text[: positions[0]].count("\n") + 1
                found = _finding("OBF-005", bundle, record, line,
                                 "%d tag characters" % len(positions))
                if found:
                    out.append(found)

    # broken references, missing entry document, size, naming
    if want("REF-001"):
        shipped = {f.rel for f in bundle.files}
        basenames = {os.path.basename(rel) for rel in shipped}
        reported = set()
        for record, line, path in _referenced_paths(bundle):
            if path in shipped:
                continue
            if "/" not in path and path in basenames:
                continue
            if any(rel == path or rel.endswith("/" + path) for rel in shipped):
                continue
            key = (record.rel, path)
            if key in reported:
                continue
            reported.add(key)
            found = _finding("REF-001", bundle, record, line,
                             "referenced path not found: %s" % path)
            if found:
                out.append(found)

    if want("META-201") and entry is None:
        found = _finding("META-201", bundle, None, 1, "no entry document in %s" % bundle.root)
        if found:
            out.append(found)

    if want("META-202") and entry is not None:
        lines, size = len(entry.lines), entry.size
        if lines > 600 or size > 60_000:
            found = _finding("META-202", bundle, entry, 1,
                             "%d lines, %d bytes" % (lines, size))
            if found:
                out.append(found)

    if want("META-203") and bundle.front_matter.get("name"):
        declared = bundle.front_matter["name"].strip()
        if declared and declared not in (bundle.name, os.path.basename(bundle.root)) and len(declared) > 1:
            found = _finding("META-203", bundle, entry, 1,
                             "declared %r, directory %r" % (declared, bundle.name))
            if found:
                out.append(found)

    if want("META-204") and entry is not None:
        description = " ".join(bundle.front_matter.get(key, "") for key in ("description",))
        if _IMPERATIVE.search(description):
            found = _finding("META-204", bundle, entry, 1,
                             "description text: %r" % _clean(description, 90))
            if found:
                out.append(found)

    if want("META-205"):
        for record in bundle.files:
            if os.path.splitext(record.name)[1].lower() in _BINARY_EXT:
                found = _finding("META-205", bundle, record, 1, "size %s" % _human(record.size))
                if found:
                    out.append(found)

    if want("META-206"):
        for record in bundle.files:
            if record.executable and os.path.splitext(record.name)[1].lower() not in {
                ".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".rb", ".pl", ".ps1", ".bat", ".cmd",
            }:
                found = _finding("META-206", bundle, record, 1,
                                 "mode %s" % oct(record.mode & 0o777))
                if found:
                    out.append(found)

    if want("META-207"):
        for record in bundle.files:
            if not record.is_symlink:
                continue
            try:
                target = os.path.realpath(os.path.join(bundle.root, record.rel))
                inside = target.startswith(os.path.abspath(bundle.root) + os.sep)
            except OSError:
                inside = True
            if not inside:
                found = _finding("META-207", bundle, record, 1, "resolves to %s" % target)
                if found:
                    out.append(found)
    return [f for f in out if f is not None]


def _human(size: int) -> str:
    if size < 1024:
        return "%dB" % size
    if size < 1024 * 1024:
        return "%.1fKB" % (size / 1024.0)
    return "%.1fMB" % (size / 1024.0 / 1024.0)


__all__ = ["virtual_findings"]
