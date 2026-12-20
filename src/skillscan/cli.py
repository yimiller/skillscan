"""Command line interface.

    skillscan [scan] PATH... [options]
    skillscan rules
    skillscan benchmark
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional, Sequence, Tuple

from . import __version__
from .baseline import DEFAULT_BASELINE_NAME, entries_for_result, write_baseline
from .rules import Category, Rule, Severity, all_rules, load_rules_file
from .scanner import scan_paths
from .report import LEVEL_ORDER, as_html, as_json, as_markdown, as_sarif, as_text

PROGRAM = "skillscan"
FORMATS = ("text", "json", "markdown", "html", "sarif")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM,
        description="Scan AI agent skill bundles for prompt-injection and "
                    "dangerous-operation signals.",
        epilog="Exit codes: 0 clean, 1 usage/IO error, 2 findings at or above --fail-on.",
    )
    parser.add_argument("--version", action="version", version="%s %s" % (PROGRAM, __version__))
    subs = parser.add_subparsers(dest="command")

    scan = subs.add_parser("scan", help="scan one or more paths")
    _add_scan_args(scan)

    rules = subs.add_parser("rules", help="list the active rule catalog")
    rules.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    rules.add_argument("--category", action="append", default=[])
    rules.add_argument("--rule", action="append", default=[], help="detail for one rule id")

    demo = subs.add_parser("demo", help="scan the shipped 240-bundle synthetic corpus")
    demo.add_argument("--bundles", type=int, default=240)
    demo.add_argument("--seed", type=int, default=7)
    demo.add_argument("--false-safe", type=int, default=20, metavar="N",
                      help="add N bundles that look documented-but-unsafe")
    demo.add_argument("-o", "--output", default="demo")
    demo.add_argument("--no-color", action="store_true")
    demo.add_argument("--no-report", action="store_true")

    audit = subs.add_parser("audit", help="project self-checks (dependency hygiene)")
    audit.add_argument("what", choices=("deps",), help="what to audit")
    audit.add_argument("--format", choices=("text", "json"), default="text")

    bench = subs.add_parser("benchmark", help="score the catalog against the built-in corpus")
    bench.add_argument("--corpus", default="", help="override corpus root (malicious/ + benign/)")
    bench.add_argument("--format", choices=("text", "json"), default="text")
    bench.add_argument("--json", action="store_true", help="shorthand for --format json")

    return parser


def _add_scan_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("paths", nargs="+", help="file or directory to scan")
    parser.add_argument("-C", "--category", action="append", default=[],
                        help="only run these categories (repeatable)")
    parser.add_argument("-s", "--severity", "--min-severity", dest="min_severity",
                        default="low", choices=[sev.value for sev in Severity],
                        help="ignore findings below this severity")
    parser.add_argument("-x", "--exclude", action="append", default=[],
                        help="glob to skip, e.g. -x 'tests/**' (repeatable)")
    parser.add_argument("--ignore-file", action="append", default=[],
                        help="additional ignore file (default: .skillscanignore in target or cwd)")
    parser.add_argument("--follow-links", action="store_true",
                        help="follow symlinked bundle directories (cycle-guarded); "
                             "without this, marketplace layouts behind symlinks are "
                             "reported as unscanned")
    parser.add_argument("--no-ignore-file", action="store_true",
                        help="ignore .skillscanignore files")
    parser.add_argument("--no-recursive", dest="recursive", action="store_false",
                        help="treat each argument as one bundle")
    parser.add_argument("--no-loose", dest="loose", action="store_false",
                        help="skip files that are not inside a SKILL.md bundle")
    parser.add_argument("--rules-file", action="append", default=[],
                        help="load extra rules from JSON (repeatable)")
    parser.add_argument("--no-builtin", action="store_true", help="use only --rules-file rules")
    parser.add_argument("--baseline", "--baseline-file", dest="baseline",
                        default=None, metavar="PATH",
                        help="accepted-findings baseline to load (default: auto-discover "
                             "%s in the cwd, target or bundle roots)" % DEFAULT_BASELINE_NAME)
    parser.add_argument("--no-baseline", action="store_true",
                        help="do not load any baseline file")
    parser.add_argument("--write-baseline", nargs="?", const=DEFAULT_BASELINE_NAME,
                        default=None, metavar="PATH",
                        help="write the accepted findings to a baseline file "
                             "(default: %s in the cwd); stale entries are pruned"
                             % DEFAULT_BASELINE_NAME)
    parser.add_argument("--fail-on", default="high",
                        choices=list(LEVEL_ORDER) + ["never"],
                        help="exit 2 when a finding of this severity or higher exists "
                             "(default: high); use 'never' to always exit 0")
    parser.add_argument("-f", "--format", action="append", default=[], choices=list(FORMATS),
                        help="output format(s); repeatable")
    for shortcut in ("json", "markdown", "html", "sarif"):
        parser.add_argument("--%s" % shortcut, dest="fmt_%s" % shortcut, action="store_true",
                            help="shortcut for --format %s%s" % (shortcut, " (alias --md)" if shortcut == "markdown" else ""))
    parser.add_argument("--md", dest="fmt_markdown", action="store_true", help="shortcut for --format markdown")
    parser.add_argument("--text", dest="fmt_text", action="store_true", help="force the terminal report even with -o")
    parser.add_argument("-o", "--output", default="",
                        help="write reports into this directory (default: stdout for text)")
    parser.add_argument("--stdout-json", action="store_true", help="print JSON instead of writing files")
    parser.add_argument("--top", type=int, default=6, help="riskiest bundles to print (default 6)")
    parser.add_argument("--show-code", type=int, default=0, metavar="N",
                        help="print up to N findings per bundle in the terminal report")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("-q", "--quiet", action="store_true", help="summary line only")
    parser.add_argument("--max-file-size", type=int, default=2048, metavar="KB",
                        help="skip files larger than this (default 2048KB)")
    parser.set_defaults(recursive=True, loose=True)


def _resolve_rules(args: argparse.Namespace) -> Tuple[List[Rule], List[str]]:
    problems: List[str] = []
    rules: List[Rule] = [] if getattr(args, "no_builtin", False) else list(all_rules())
    for path in getattr(args, "rules_file", []) or []:
        try:
            extra = load_rules_file(path)
        except Exception as exc:  # noqa: BLE001 - surfaced to the user as a message
            problems.append("cannot load ruleset %s: %s" % (path, exc))
            continue
        known = {rule.id for rule in rules}
        for rule in extra:
            if rule.id in known:
                problems.append("custom rule %s replaces the built-in rule with the same id" % rule.id)
                rules = [r for r in rules if r.id != rule.id]
            rules.append(rule)
    categories = set(getattr(args, "category", []) or [])
    if categories:
        unknown = categories - {c.value for c in Category}
        if unknown:
            problems.append("unknown categories: %s" % ", ".join(sorted(unknown)))
        rules = [r for r in rules if r.category.value in categories]
    return rules, problems


def _write(name: str, payload: str, args: argparse.Namespace) -> Optional[str]:
    if args.stdout_json and name.endswith(".json"):
        print(payload)
        return None
    target = args.output
    if not target:
        if name in ("terminal.txt",):
            return None
        sys.stderr.write("skillscan: --output is required to write %s\n" % name)
        return None
    if os.path.isdir(target) or target.endswith(os.sep) or not os.path.splitext(target)[1]:
        os.makedirs(target, exist_ok=True)
        path = os.path.join(target, name)
    else:
        parent = os.path.dirname(os.path.abspath(target))
        os.makedirs(parent, exist_ok=True)
        path = target if name == "terminal.txt" else os.path.join(
            os.path.dirname(os.path.abspath(target)),
            "%s-%s" % (os.path.splitext(os.path.basename(target))[0], name.split(".", 1)[-1]))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(payload)
    return path


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = all_rules()
    if args.category:
        wanted = set(args.category)
        rules = [r for r in rules if r.category.value in wanted]
    if args.rule:
        wanted_ids = set(args.rule)
        rules = [r for r in rules if r.id in wanted_ids]
    if args.format == "json":
        print(json.dumps([r.to_dict() for r in rules], ensure_ascii=False, indent=2))
        return 0
    if args.format == "markdown":
        print("| ID | Severity | Category | Signal |")
        print("| --- | --- | --- | --- |")
        for rule in rules:
            print("| `%s` | %s | %s | %s |" % (rule.id, rule.severity.value,
                                               rule.category.value, rule.title))
        return 0
    current = None
    for rule in rules:
        if rule.category != current:
            current = rule.category
            print("\n%s" % current.value.upper())
        print("  %-9s %-8s %s" % (rule.id, rule.severity.value, rule.title))
        print("            %s" % rule.why.split(". ")[0].strip())
    print("\n%d rules, %d categories" % (len(rules), len({r.category for r in rules})))
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    from .benchmark import run_benchmark, text_report

    corpus = args.corpus or None
    try:
        outcome = run_benchmark(corpus)
    except FileNotFoundError as exc:
        sys.stderr.write("skillscan: corpus not found: %s\n" % exc)
        return 1
    if (args.format == "json") or args.json:
        print(json.dumps(outcome, ensure_ascii=False, indent=2))
    else:
        print(text_report(outcome))
    return 0


def _cmd_scan(args: argparse.Namespace, target_label: str) -> int:
    rules, problems = _resolve_rules(args)
    for problem in problems:
        sys.stderr.write("skillscan: %s\n" % problem)
    if not rules and not args.no_builtin:
        sys.stderr.write("skillscan: no rules left after filtering\n")
        return 1
    try:
        result = scan_paths(
            args.paths,
            rules=rules,
            recursive=args.recursive,
            include_loose=args.loose,
            excludes=tuple(args.exclude),
            ignore_files=tuple(() if args.no_ignore_file else ((".skillscanignore",) + tuple(args.ignore_file))),
            min_severity=Severity(args.min_severity),
            categories=None,  # already applied while resolving rules
            max_bytes=args.max_file_size * 1024,
            follow_links=args.follow_links,
            baseline=False if args.no_baseline else args.baseline,
        )
    except FileNotFoundError as exc:
        sys.stderr.write("skillscan: path not found: %s\n" % exc.filename)
        return 1
    except OSError as exc:
        sys.stderr.write("skillscan: cannot read target: %s\n" % exc)
        return 1
    except ValueError as exc:
        sys.stderr.write("skillscan: cannot load baseline: %s\n" % exc)
        return 1

    if args.write_baseline is not None:
        try:
            written_entries = write_baseline(args.write_baseline, entries_for_result(result))
        except OSError as exc:
            sys.stderr.write("skillscan: cannot write baseline %s: %s\n"
                             % (args.write_baseline, exc))
            return 1
        sys.stderr.write("wrote baseline %d entries to %s\n"
                         % (written_entries, args.write_baseline))

    formats = list(args.format)
    for shortcut in ("json", "markdown", "html", "sarif", "text"):
        if getattr(args, "fmt_%s" % shortcut, False) and shortcut not in formats:
            formats.append(shortcut)
    if not formats:
        formats = ["text"]
    if "json" in formats and len(result.bundles) > 400:
        sys.stderr.write("skillscan: large tree; JSON output will hold every finding line\n")

    if args.quiet:
        counts = result.counts()
        worst = result.worst_bundle()
        print("skillscan %d findings (critical %d, high %d) across %d of %d bundles"
              % (len(result.findings), counts["critical"], counts["high"],
                 len(result.risky_bundles()), len(result.bundles)))
    elif "text" in formats:
        print(as_text(result, target_label, color=not args.no_color and sys.stdout.isatty(),
                      max_files=args.top, max_per_file=args.show_code or 8))

    written: List[str] = []
    if "json" in formats and not args.stdout_json:
        written.append(_write("skillscan-report.json", as_json(result, target_label), args))
    if "markdown" in formats:
        written.append(_write("skillscan-report.md", as_markdown(result, target_label), args))
    if "html" in formats:
        written.append(_write("skillscan-report.html", as_html(result, target_label), args))
    if "sarif" in formats:
        written.append(_write("skillscan-report.sarif", as_sarif(result, target_label), args))
    for path in [p for p in written if p]:
        sys.stderr.write("wrote %s\n" % path)

    if args.fail_on == "never":
        return 0
    threshold = Severity.LOW
    if args.fail_on in {"critical", "high", "medium", "low"}:
        threshold = Severity(args.fail_on)
    else:  # 'clean' means "fail if anything at all is found"
        threshold = Severity.LOW
    for finding in result.findings:
        if finding.rule.severity.rank >= threshold.rank:
            return 2
    return 0


def _force_utf8_stdout() -> None:
    """Windows consoles default to cp1252; evidence snippets and the CJK rule
    titles would raise UnicodeEncodeError there. Fall back to replacement
    characters rather than crashing a CI job that is otherwise fine."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):  # pragma: no cover - exotic stdio
            pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    _force_utf8_stdout()
    argv = list(sys.argv[1:] if argv is None else argv)
    known = {"scan", "rules", "benchmark", "demo", "audit"}
    if argv and argv[0] not in known and not argv[0].startswith("-"):
        argv.insert(0, "scan")
    if not argv:
        argv = ["--help"]

    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or ("scan" if getattr(args, "paths", None) else "--help")
    target_label = ", ".join(os.path.basename(os.path.abspath(p)) for p in getattr(args, "paths", []))

    if command == "rules":
        return _cmd_rules(args)
    if command == "audit":
        from .selfcheck import audit_dependencies

        return audit_dependencies(args.what, args.format)
    if command == "demo":
        from .demo import run_demo

        return run_demo(args.bundles, args.seed, args.false_safe, args.output,
                        color=not args.no_color, write_report=not args.no_report)
    if command == "benchmark":
        return _cmd_benchmark(args)
    if command == "scan":
        if not args.paths:
            sys.stderr.write("skillscan: no path given\n")
            return 1
        for path in args.paths:
            if not os.path.exists(path):
                sys.stderr.write("skillscan: path not found: %s\n" % path)
                return 1
        return _cmd_scan(args, target_label)
    parser.print_help()
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
