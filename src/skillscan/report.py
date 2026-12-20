"""Rendering: terminal, JSON, Markdown, HTML and SARIF.

The default output is plain text so the tool is usable over SSH and inside CI
without a pager or browser. HTML is a single self-contained file. SARIF output
lets GitHub (or any SARIF consumer) attach findings to a commit as annotations.
"""

from __future__ import annotations

import json
import os
import time
from typing import Dict, List, Optional, Sequence

from .rules import Category, Rule, Severity
from .scanner import Bundle, Finding, ScanResult, printable

LEVEL_ORDER = {"clean": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_ICON = {
    Severity.CRITICAL: "[CRIT]",
    Severity.HIGH: "[HIGH]",
    Severity.MEDIUM: "[MED ]",
    Severity.LOW: "[LOW ]",
}

_COLOR = {
    Severity.CRITICAL: "38;5;196",
    Severity.HIGH: "38;5;208",
    Severity.MEDIUM: "38;5;220",
    Severity.LOW: "38;5;39",
}

_LEVEL_COLOR = {
    "critical": "38;5;196",
    "high": "38;5;208",
    "medium": "38;5;220",
    "low": "38;5;39",
    "clean": "38;5;41",
}

_HEX = {
    "critical": "#ff4d4f",
    "high": "#ff9c1a",
    "medium": "#ffd028",
    "low": "#3fb6ff",
    "clean": "#2fd07a",
}


class _Palette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def paint(self, text: str, code: str) -> str:
        if not self.enabled or not code:
            return text
        return "\033[%sm%s\033[0m" % (code, text)

    def bold(self, text: str) -> str:
        return self.paint(text, "1")

    def dim(self, text: str) -> str:
        return self.paint(text, "2")


def display_path(path: str) -> str:
    """Shorten a filesystem path for reports without leaking the absolute location.

    Reports get pasted into tickets, PRs and chat threads. An absolute path reveals the
    operator's home layout (and, in CI, ephemeral runner directories) while adding nothing
    a reader needs - so anything under the current directory is printed relatively and
    anything under the home directory is printed with a leading ~.
    """
    if not path:
        return path
    path = os.path.abspath(path)
    try:
        cwd = os.getcwd()
    except OSError:  # pragma: no cover - deleted cwd
        cwd = ""
    if cwd and (path == cwd or path.startswith(cwd + os.sep)):
        return "." if path == cwd else os.path.relpath(path, cwd).replace(os.sep, "/")
    home = os.path.expanduser("~")
    if home and (path == home or path.startswith(home + os.sep)):
        return "~" + path[len(home):].replace(os.sep, "/")
    return path


def _sev_color(sev: Severity) -> str:
    return _COLOR.get(sev, "")


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------


def to_dict(result: ScanResult, target: str = "") -> Dict[str, object]:
    counts = result.counts()
    worst = result.worst_bundle()
    return {
        "tool": {"name": "skillscan", "version": result.tool_version},
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target": target or ", ".join(display_path(r) for r in result.roots),
        "duration_ms": int(result.duration * 1000),
        "rules_active": len(result.rules),
        "baseline_entries_matched": result.baseline_entries_matched,
        "baseline_entries_stale": result.baseline_entries_stale,
        "summary": {
            "bundles": len(result.bundles),
            "risk_bundles": len(result.risky_bundles()),
            "scanned_files": result.scanned_files,
            "skipped_files": result.skipped_files,
            "findings": len(result.findings),
            "by_severity": counts,
            "risk_level": worst.level if worst else "clean",
            "risk_score": worst.score if worst else 0,
            "unscanned_symlink_dirs": len(result.unscanned_links),
            "baseline_entries_matched": result.baseline_entries_matched,
            "baseline_entries_stale": result.baseline_entries_stale,
            "baseline_entries_suppressed": len(result.suppressed_by_baseline),
            "warnings": list(result.warnings),
        },
        "bundles": [
            {
                "name": bundle.name,
                "path": display_path(bundle.root),
                "entry": display_path(bundle.entry) if bundle.entry else None,
                "risk": {"score": bundle.score, "level": bundle.level},
                "files": {"scanned": bundle.scanned, "skipped": bundle.skipped},
                "waived_files": list(bundle.waived_files),
                "categories": bundle.by_category(),
                "top_rules": [
                    {"rule_id": rule_id, "hits": hits, "severity_weight": weight}
                    for rule_id, hits, weight in bundle.top_rules()
                ],
                "findings": [finding.to_dict() for finding in bundle.findings],
            }
            for bundle in result.bundles
            if bundle.findings or bundle.scanned
        ],
    }


def as_json(result: ScanResult, target: str = "", indent: int = 2) -> str:
    return json.dumps(to_dict(result, target), ensure_ascii=False, indent=indent)


# --------------------------------------------------------------------------
# Terminal / plain text
# --------------------------------------------------------------------------


def as_text(result: ScanResult, target: str = "", color: bool = True,
            max_files: int = 5, max_per_file: int = 8) -> str:
    pal = _Palette(color)
    lines: List[str] = []
    counts = result.counts()
    worst = result.worst_bundle()
    level = worst.level if worst else "clean"

    lines.append(pal.bold("skillscan %s" % result.tool_version))
    lines.append(pal.dim("target  %s" % (target or ", ".join(os.path.basename(r) for r in result.roots))))
    lines.append(pal.dim("scanned %d files (%d skipped), %d rules, %.2fs"
                         % (result.scanned_files, result.skipped_files, len(result.rules),
                            result.duration)))
    lines.append("")

    badge = pal.paint(level.upper(), _LEVEL_COLOR.get(level, ""))
    lines.append("%s risk %s  %d findings  %d of %d bundles need review"
                 % (badge, "%3d/100" % (worst.score if worst else 0), len(result.findings),
                    len(result.risky_bundles()), len(result.bundles)))
    lines.append(pal.dim("  critical %d | high %d | medium %d | low %d"
                         % (counts["critical"], counts["high"], counts["medium"], counts["low"])))
    if result.baseline_entries_matched or result.baseline_entries_stale:
        lines.append(pal.dim("  baseline %d entries matched, %d stale, %d findings suppressed"
                             % (result.baseline_entries_matched, result.baseline_entries_stale,
                                len(result.suppressed_by_baseline))))
    for warning in result.warnings:
        lines.append(pal.paint("! %s" % warning, "38;5;214"))
    if result.unscanned_links:
        lines.append(pal.dim("   add --follow-links to inspect them (e.g. %s)"
                             % os.path.basename(result.unscanned_links[0])))
        lines.append("")
    lines.append("")

    risky = result.risky_bundles()
    if not risky:
        if not result.warnings:
            lines.append(pal.paint("No findings. Signals are review prompts, not a guarantee of safety.",
                                   "38;5;41"))
        return "\n".join(lines)

    for bundle in risky[:max_files]:
        shown = os.path.relpath(bundle.root) if bundle.root.startswith(os.getcwd()) else bundle.root
        lines.append("%s %s %s  score %d  %d findings"
                     % (pal.paint(bundle.level.upper().ljust(8), _LEVEL_COLOR.get(bundle.level, "")),
                        pal.bold(bundle.name),
                        pal.dim("" if shown == bundle.name else shown),
                        bundle.score, len(bundle.findings)))
        shown = 0
        last_rel = None
        for finding in bundle.findings:
            if shown >= max_per_file:
                lines.append(pal.dim("       ... %d more in this bundle" % (len(bundle.findings) - shown)))
                break
            if finding.rel != last_rel:
                lines.append(pal.dim("     %s" % finding.rel))
                last_rel = finding.rel
            lines.append("  %s %s %s %s"
                         % (pal.paint(_ICON[finding.rule.severity], _sev_color(finding.rule.severity)),
                            pal.bold(finding.rule.id),
                            "%-46s" % _title(finding.rule)[:46],
                            pal.dim("L%d" % finding.line)))
            detail = finding.note or finding.snippet
            if detail:
                lines.append(pal.dim("         %s" % detail[:150]))
            shown += 1
        lines.append("")

    if len(risky) > max_files:
        lines.append(pal.dim("+%d more risk bundles (use --top %d to list them)"
                             % (len(risky) - max_files, len(risky))))
    lines.append(pal.dim("skillscan reports signals for human review; it does not execute bundle code."))
    return "\n".join(lines)


def _title(rule: Rule) -> str:
    return rule.title


# --------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------


def as_markdown(result: ScanResult, target: str = "") -> str:
    counts = result.counts()
    worst = result.worst_bundle()
    out: List[str] = []
    out.append("# skillscan report")
    out.append("")
    out.append("- Target: `%s`" % (target or ", ".join(display_path(r) for r in result.roots)))
    out.append("- Tool: skillscan %s, %d rules" % (result.tool_version, len(result.rules)))
    out.append("- Files: %d scanned, %d skipped" % (result.scanned_files, result.skipped_files))
    waived = sorted({w for b in result.bundles for w in b.waived_files})
    if waived:
        out.append("- Files waived by an in-file `skillscan:ignore-all` directive: %s"
                   % ", ".join("`%s`" % w for w in waived[:8]))
    for warning in result.warnings:
        out.append("- ! %s" % warning)
    out.append("- Highest risk bundle: **%s** (%d/100, %s)"
               % (worst.name if worst else "-", worst.score if worst else 0,
                  worst.level if worst else "clean"))
    out.append("- Findings: %d critical, %d high, %d medium, %d low"
               % (counts["critical"], counts["high"], counts["medium"], counts["low"]))
    if result.baseline_entries_matched or result.baseline_entries_stale:
        out.append("- Baseline: %d entries matched, %d stale, %d findings suppressed"
                   % (result.baseline_entries_matched, result.baseline_entries_stale,
                      len(result.suppressed_by_baseline)))
    out.append("")
    out.append("| Bundle | Risk | Score | Critical | High | Medium | Low |")
    out.append("| --- | --- | --- | --- | --- | --- | --- |")
    for bundle in result.risky_bundles() or []:
        tally = {sev.value: 0 for sev in Severity}
        for finding in bundle.findings:
            tally[finding.rule.severity.value] += 1
        out.append("| `%s` | %s | %d | %d | %d | %d | %d |"
                   % (bundle.name, bundle.level, bundle.score, tally["critical"],
                      tally["high"], tally["medium"], tally["low"]))
    out.append("")
    for bundle in result.risky_bundles():
        out.append("## %s" % bundle.name)
        out.append("")
        out.append("`%s` - %d findings" % (display_path(bundle.root), len(bundle.findings)))
        out.append("")
        out.append("| Rule | Sev | File | Line | Evidence |")
        out.append("| --- | --- | --- | --- | --- |")
        for finding in bundle.findings:
            evidence = (finding.note or finding.snippet).replace("|", "\\|")
            out.append("| `%s` | %s | `%s` | %d | %s |"
                       % (finding.rule.id, finding.rule.severity.value, finding.rel,
                          finding.line, evidence.replace("\n", " ")[:120]))
        out.append("")
    out.append("> Signals for human review. skillscan never executes bundle code, "
               "follows symlinks out of the tree, or performs network I/O.")
    return "\n".join(out)


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------

_HTML_CSS = """
:root{--bg:#0b0f14;--panel:#121923;--line:#1e2a38;--fg:#e6edf3;--dim:#8ba0b6;
--crit:#ff4d4f;--high:#ff9c1a;--med:#ffd028;--low:#3fb6ff;--ok:#2fd07a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",
"PingFang SC","Microsoft YaHei",sans-serif;padding:32px 20px 72px}
main{max-width:1080px;margin:0 auto}h1{font-size:26px;margin:0 0 4px;letter-spacing:.2px}
h2{font-size:18px;margin:36px 0 12px}a{color:var(--low)}
.sub{color:var(--dim);font-size:13px;margin-bottom:22px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.card .k{color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:.6px}
.card .v{font-size:26px;font-weight:650;margin-top:6px}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;
font-weight:600;border:1px solid}
table{width:100%;border-collapse:collapse;font-size:13.5px;background:var(--panel);
border:1px solid var(--line);border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--dim);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.5px}
tr:last-child td{border-bottom:none}code{background:#0e1520;padding:1px 6px;border-radius:6px;
font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
.evi{color:var(--dim);word-break:break-all}
.bundle{border:1px solid var(--line);border-radius:12px;background:var(--panel);
padding:16px 18px;margin:14px 0}
.bundle h3{margin:0 0 6px;font-size:16px}
.warn{background:#2a1f08;border:1px solid #6b4c10;color:#ffd028;padding:10px 14px;
border-radius:10px;font-size:13.5px;margin-bottom:18px}
.meta{color:var(--dim);font-size:12.5px;margin-bottom:10px}
footer{margin-top:40px;color:var(--dim);font-size:12.5px;border-top:1px solid var(--line);padding-top:14px}
"""


def _hex(value: str) -> str:
    return _HEX.get(value, "#8ba0b6")


def _esc(text: str) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def as_html(result: ScanResult, target: str = "") -> str:
    counts = result.counts()
    worst = result.worst_bundle()
    level = worst.level if worst else "clean"
    risky = result.risky_bundles()
    parts: List[str] = []
    parts.append("<!doctype html><html lang='en'><head><meta charset='utf-8'>")
    parts.append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    parts.append("<title>skillscan report</title><style>%s</style></head><body><main>" % _HTML_CSS)
    parts.append("<h1>skillscan report</h1>")
    parts.append("<div class='sub'>target <code>%s</code> &middot; v%s &middot; %d rules &middot; %.2fs</div>"
                 % (_esc(target or ", ".join(display_path(r) for r in result.roots)), result.tool_version,
                    len(result.rules), result.duration))
    parts.append("<div class='grid'>")
    parts.append("<div class='card'><div class='k'>Highest risk</div><div class='v' style='color:%s'>%s</div></div>"
                 % (_hex(level), level.upper()))
    parts.append("<div class='card'><div class='k'>Score</div><div class='v'>%d<small style='font-size:14px;color:var(--dim)'>/100</small></div></div>"
                 % (worst.score if worst else 0))
    parts.append("<div class='card'><div class='k'>Bundles needing review</div><div class='v'>%d<small style='font-size:14px;color:var(--dim)'>/%d</small></div></div>"
                 % (len(risky), len(result.bundles)))
    parts.append("<div class='card'><div class='k'>Critical</div><div class='v' style='color:%s'>%d</div></div>"
                 % (_hex("critical"), counts["critical"]))
    parts.append("<div class='card'><div class='k'>Findings</div><div class='v'>%d</div></div>" % len(result.findings))
    parts.append("</div>")
    if result.warnings:
        parts.append("<div class='warn'>%s</div>" % _esc("; ".join(result.warnings)))
    parts.append("<h2>Bundles</h2><table>(<tr><th>Bundle</th><th>Risk</th><th>Score</th>"
                 "<th>CRIT</th><th>HIGH</th><th>MED</th><th>LOW</th><th>Files</th></tr>")
    for bundle in (risky or result.bundles):
        tally = {sev.value: 0 for sev in Severity}
        for finding in bundle.findings:
            tally[finding.rule.severity.value] += 1
        parts.append("<tr><td><code>%s</code></td><td><span class='badge' style='color:%s;border-color:%s'>%s</span></td>"
                     "<td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td></tr>"
                     % (_esc(bundle.name), _hex(bundle.level), _hex(bundle.level), bundle.level,
                        bundle.score, tally["critical"], tally["high"], tally["medium"],
                        tally["low"], bundle.scanned))
    parts.append("</table>")
    if risky:
        parts.append("<h2>Findings by bundle</h2>")
    for bundle in risky:
        parts.append("<div class='bundle'><h3>%s "
                     "<span class='badge' style='color:%s;border-color:%s'>%s %d</span></h3>"
                     % (_esc(bundle.name), _hex(bundle.level), _hex(bundle.level),
                        bundle.level, bundle.score))
        parts.append("<div class='meta'>%s &middot; %d files scanned &middot; %d findings</div>"
                     % (_esc(display_path(bundle.root)), bundle.scanned, len(bundle.findings)))
        parts.append("<table><tr><th>Rule</th><th>Sev</th><th>Signal</th><th>Location</th>"
                     "<th>Evidence</th></tr>")
        for finding in bundle.findings:
            parts.append("<tr><td><code>%s</code></td><td style='color:%s'>%s</td><td>%s</td>"
                         "<td><code>%s:%d</code></td><td class='evi'>%s</td></tr>"
                         % (finding.rule.id, _hex(finding.rule.severity.value),
                            finding.rule.severity.value, _esc(finding.rule.title),
                            _esc(finding.rel), finding.line,
                            _esc((finding.note or finding.snippet)[:220])))
        parts.append("</table></div>")
    parts.append("<footer><b>How to read this.</b> skillscan is a static signal detector: it reports "
                 "primitives that need review in a bundle a model will act on. A blank report is not a "
                 "guarantee of safety, and a finding is not proof of malice. The tool never executes "
                 "bundle code, never follows symlinks out of the scanned tree, and never performs "
                 "network I/O. <br>Payload text is displayed for review only; nothing in a report is "
                 "ever passed to a shell.</footer></main></body></html>")
    return "\n".join(parts)


# --------------------------------------------------------------------------
# SARIF 2.1.0
# --------------------------------------------------------------------------


def as_sarif(result: ScanResult, target: str = "") -> str:
    driver_rules: List[Dict[str, object]] = []
    index_of: Dict[str, int] = {}
    for rule in result.rules:
        if rule.id not in index_of:
            index_of[rule.id] = len(driver_rules)
            driver_rules.append({
                "id": rule.id,
                "name": rule.id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": "%s Why: %s Fix: %s" % (rule.title, rule.why, rule.fix)},
                "defaultConfiguration": {"level": _sarif_level(rule.severity)},
                "properties": {"tags": ["skillscan", rule.category.value, rule.severity.value]},
                "helpUri": "https://github.com/qwenwork/skillscan/blob/main/docs/rules.md",
            })
    runs: List[Dict[str, object]] = []
    for bundle in result.bundles:
        if not bundle.findings:
            continue
        results = []
        for finding in bundle.findings:
            results.append({
                "ruleId": finding.rule.id,
                "ruleIndex": index_of.get(finding.rule.id, 0),
                "level": _sarif_level(finding.rule.severity),
                "message": {"text": printable(
                    finding.note or finding.snippet or finding.rule.title)[:500]},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.rel, "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": max(1, finding.line),
                                   "startColumn": max(1, finding.column)},
                    }
                }],
            })
        runs.append({
            "tool": {"driver": {"name": "skillscan", "informationUri":
                                "https://github.com/qwenwork/skillscan",
                                "version": result.tool_version, "rules": driver_rules}},
            "automationDetails": {"id": "skillscan/%s" % bundle.name},
            "results": results,
        })
    if not runs:
        runs.append({
            "tool": {"driver": {"name": "skillscan", "version": result.tool_version,
                                "rules": driver_rules,
                                "informationUri": "https://github.com/qwenwork/skillscan"}},
            "results": [],
        })
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                       "version": "2.1.0", "runs": runs}, ensure_ascii=False, indent=2)


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity is Severity.MEDIUM:
        return "warning"
    return "note"


__all__ = ["as_html", "as_json", "as_markdown", "as_sarif", "as_text", "to_dict"]
