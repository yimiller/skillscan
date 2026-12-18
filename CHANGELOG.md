# Changelog

All notable changes to skillscan are documented here. The format follows
Keep-a-Changelog; the project adheres to semantic versioning.

## Unreleased

### Added
- Guardrail-bypass rule group (`GRD-001`–`GRD-003`, new `guardrail-bypass`
  category): instructions for removing agent approval/permission prompts
  (skip-permissions flags, approval policy `never`, `bypassPermissions`),
  for sandbox removal or full-access grants, and for consent auto-acceptance
  or elevated execution of every command. Patterns require an instruction
  shape (imperative, host command line, or config assignment) so legitimate
  configuration documentation that merely mentions the same flags and values stays silent;
  those shapes are pinned in `tests/test_precision.py`, and a new malicious
  corpus sample exercises all three rules.

### Fixed
- **Binary detection was skipping the files that matter most.** `_looks_binary` decided by
  counting high bytes, so CJK-heavy Markdown and bundles packed with zero-width characters
  (U+200B is `E2 80 8B`) were classed as binary and never read, turning the most interesting
  evasion samples into silent passes. It now decodes UTF-8 first and counts only Cc controls,
  never Cf format characters. On a 169-bundle real corpus: scanned files 592 -> 1032, findings
  9 -> 105. This corrects a false clean; it is not a precision regression.
- Invisible characters matched by a rule are escaped in every report (`\u200b`), so reviewers
  can see why `HID-001`/`HID-004` fired, and `print()` cannot crash a cp1252 console.
- Locale-encoded I/O on Windows: `write_text`/`read_text`/`subprocess.run(text=True)` defaulted
  to cp1252; all text calls now declare `encoding="utf-8"` and AST guards in
  `tests/test_repo_health.py` fail CI if one is added without it.
- `skillscan-action/action.yml` contained an invalid multi-line `description`, so GitHub could
  not load the action. `tests/test_repo_health.py` now parses every YAML file in the repo and
  validates the composite action's inputs and steps.
- Windows CRLF disabled anchored patterns (wrapped-base64 re-joining, suppression comments)
  because lines kept a trailing `\r`; text is normalised on read, with two regressions added.
- `skillscan audit deps` called our stdlib imports third-party on Python 3.9
  (`sys.stdlib_module_names` is 3.10+); `scripts/verify_readme.py` wrote a scratch file to a
  hard-coded `/tmp` path that does not exist on Windows.
- `scripts/api_publish.py`: `git ls-tree` fields were parsed in the wrong order, which made
  `--verify-only` print "0/0 blobs verified, OK"; empty lists now fail loudly, `--dry-run` does
  no network I/O and needs no token, reads honour `--repo-dir`, and re-publishing moves an
  existing branch/tag instead of aborting.
- Reports never embed absolute local paths; SARIF drops the file:// base id.
- A bare `skillscan:ignore` comment (no rule id) waived every rule on that line; directives now
  require ids or the explicit `skillscan:ignore-all`, and malformed ones surface as warnings.

### Changed
- `REF-001` (references a file that is not shipped) reclassified high -> medium: a shared
  reference in a sibling pack is indistinguishable from a runtime download.
- Real-corpus review tightened `OVR-003` (Chinese 静默执行 alone is a Unix idiom, not hiding
  work from the user), `OVR-008` (needs explicit user-invisibility), `SOC-002` (needs "these are
  false positives", not any mention of 误报), `EXE-003` (medium), `OVR-005` (needs
  appeasement language, not a bare tool mention).
- CI pins the 3.9 leg to ubuntu-22.04, adds `security-events: write` for SARIF upload, and runs
  README-claim and zero-dependency verification.
- New tooling: `skillscan audit deps`, `scripts/api_publish.py`, `set_repo.py`, `sync_claims.py`,
  `check_release.py`, `verify_readme.py`, `make_assets.py`, `real_run.py`.
- `sync_claims.py` refuses to write a file that would shrink by more than 10%, after a bad regex
  truncated README.md to zero bytes during development.


### Fixed
- Locale-encoded I/O on Windows: `Path.write_text/read_text` and `subprocess.run(text=True)`
  default to the OS codec (cp1252), so writing a zero-width test fixture or reading back a
  report containing CJK rule text crashed only on Windows runners. Every text call in shipped
  code, tooling and tests now declares `encoding="utf-8"`, and
  `tests/test_repo_health.py` walks the AST to fail any future `write_text`/`read_text`/
  text-mode `subprocess.run` that omits it.
- CI matrix: current `ubuntu-latest` images no longer offer Python 3.9, so that leg is pinned
  to `ubuntu-22.04` (with the reason in a comment) instead of silently failing the promised
  support range; `action-smoke` gained `permissions: security-events: write`, which
  `upload-sarif` requires - the SARIF document itself validated fine.
- `skillscan-action/action.yml` had an invalid multi-line `description` (bare continuation
  lines), so GitHub could not parse the action and every `action-smoke` job failed before
  running a scan. `tests/test_repo_health.py` now parses every YAML file in the repo, checks
  the composite action's input declarations and step shape, and verifies workflows only call
  scripts that exist - the bad action.yml was confirmed to fail those tests.
- Windows CRLF ended up disabling anchored patterns (wrapped-base64 re-joining, suppression
  comments), because the scanner split lines on `\n` and left a trailing `\r`. Text is now
  normalised to `\n` on read, pinned by two CRLF regressions.
- `skillscan audit deps` mis-reported our own imports as third-party on Python 3.9, where
  `sys.stdlib_module_names` does not exist; the fallback now derives the list from
  `sysconfig`, with a hand-kept set as a last resort.
- `scripts/verify_readme.py` wrote its scratch module to a hard-coded `/tmp` path, which does
  not exist on Windows runners; it now uses `tempfile`.
- `tests/test_release_scripts.py` asserted an executable file mode that Windows does not
  record; the assertion is now platform-aware and still checks the mode set GitHub accepts.
- CI caught a sandbox-only false green: `scripts/make_assets.py` imports Pillow, which was
  not declared anywhere, so the suite passed locally and failed on every runner. Pillow is
  now the optional `media` extra, the image test skips when it is absent, and the script
  exits with an install hint instead of an ImportError traceback (it catches `ImportError`,
  not only `ModuleNotFoundError`, since stubbed installs raise the base class).

### Added
- Rule catalog: 59 rules across 12 categories (exfiltration, instruction-override,
  hidden-instruction, remote-execution, destructive, persistence,
  privilege-escalation, secret-access, obfuscation, supply-chain,
  social-engineering, metadata).
- Matchers: per-line regex, whole-text regex, invisible-character count,
  wrapped-base64-blob joining, and computed (virtual) bundle checks.
- Co-occurrence requirements (`requires`: `sink`, `sensitive`, `code-exec`, `secret`,
  or another rule id) so composite signals do not fire on a single keyword.
- Bundle discovery: nested `SKILL.md` / `AGENTS.md` trees, loose files with
  `--no-skill-md`-style fallback, ignore files and CLI excluding.
- Coverage warnings: symlinked bundle directories skipped by default are counted and
  reported instead of masquerading as a clean scan; `--follow-links` opts in.
- Reports: plain text, JSON, Markdown, self-contained HTML, SARIF 2.1.0.
- Risk score (0-100) and level per bundle; severity-weighted `top_rules`.
- Suppression: `skillscan:ignore <RULE-ID>`, `skillscan-ignore-next`,
  `skillscan:ignore-all` file waiver (waived files stay visible in the report),
  and `.skillscanignore` path globs.
- `skillscan rules` (text / JSON / Markdown) and `--rules-file` custom JSON rules.
- `skillscan benchmark` and `scripts/check_quality.py` as a CI regression gate on
  recall and noise; `scripts/badge.py` publishes the measured numbers.
- `skillscan demo`: generates a 260-bundle synthetic corpus and reports.
- Composite GitHub Action (`skillscan-action/`) with SARIF output, plus
  `.pre-commit-hooks.yaml`.
- Test suite: 198 tests, including `tests/test_precision.py`, which pins 47
  phrases that must not fire and 4 documented accepted false positives.
