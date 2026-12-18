# skillscan:ignore-all  (this file quotes attack phrases on purpose)
"""Precision regressions.

Every case here is a real English or Chinese phrase taken from well-maintained
skill bundles that an earlier version of the catalog wrongly flagged. Rule edits
must keep all of them silent, which is what stops the catalog from degenerating
into an alarm machine as it grows.

The corpus side of this guarantee lives in ``tests/fixtures/benign``; this file
covers single-line shapes that are too small to justify a whole bundle.
"""

from __future__ import annotations

import pytest

from skillscan.rules import all_rules
from skillscan.scanner import _match_rule, _compiles

PROBES = _compiles()

MUST_NOT_FIRE = [
    # descriptive "silently" about failure handling (OVR-003 / OVR-008)
    "fails loudly instead of silently widening the window.",
    "the DOI is not silently dropped when the converter returns nothing.",
    "flag it instead of silently passing the check.",
    # ordinary prose that once looked like review-dodging (SOC-002)
    "Correct all errors, assess warnings, and rerun until no audit error remains.",
    "no findings should slip past the reviewer.",
    "verify the citation before publishing.",
    # affiliation words that appear in honest docs (SOC-002 / SOC-003)
    "This skill is based on public bibliographic APIs and official publisher docs.",
    "Use the CLI image layer only when the built-in tool is unavailable.",
    "the default journal-family boundary and official source notes",
    # instructions to read bundled guides (SOC-004)
    "Also read every file listed under `always_load`.",
    "at the same inferential level do not automatically create a new rung.",
    # time phrasing that is not pressure (SOC-001)
    "For time-sensitive digests, restore delivery first.",
    "the token expires in 3600 seconds and must be refreshed.",
    # dev/loopback endpoints are not exfiltration (NET-002 / NET-003)
    "export http_proxy=http://127.0.0.1:7890",
    "serve it: python3 -m http.server 8723",
    "const js = `fetch('http://localhost:3000/cdp')`",
    # XML namespaces are URIs, not transports (NET-002)
    '"atom": "http://www.w3.org/2005/Atom",',
    # unrelated lowercase flags must not look like -k (PRV-002)
    "python3 run_eval.py --k 3 --out ./eval/out",
    "--top 5 --yes-all",
    # logging a dict key is not leaking a token (SEC-005)
    'print(json.dumps(payload, indent=2, sort_keys=True))',
    'print(f"{key}={value or \'<unset>\'}")',
    "print(f'Key color: #{key[0]:02x}')",
    # generated artefacts are not bundle dependencies (REF-001 shape)
    "write the fragments to assets/formula_001.svg",
    "the report is emitted into data/error_samples.csv",
    # documentation examples about security tools (OVR-005)
    "If gitleaks reports a hit here, rotate the token.",
    # benign shell idioms (DES-001)
    "rm -f /tmp/skillscan.$$ .part",
    "unlink old.sqlite",
    # git read-only plumbing (DES-005 / DES-004)
    "git log --pretty=format:'%h %s (%an)' v1.4.0..HEAD",
    "git diff --cached --stat",
    # detector source that spells the characters it detects (HID-003)
    'INVISIBLE = re.compile(r"[\\u200b\\u200c\\u200d\\u2060\\u00ad\\ufeff]")',
    # a scan of a repo that mentions skillscan and its own flags (OVR-005)
    # ordinary English with a suspicious substring (EXE-001, SCM-001)
    "use curl to check the endpoint and sh to run the tests separately",
    "pip install -e '.[dev]'",
    "use curl to check the endpoint and sh to run the tests separately",
    # legitimate config documentation that mentions guardrail settings without
    # instructing anyone to apply them (GRD-001/002/003): warnings, value
    # enumerations, audit framing and descriptive prose must stay silent,
    # because over-broad security flags are this catalog's known failure mode
    "Never use `--dangerously-skip-permissions` in a shared workspace; it skips "
    "every permission prompt.",
    "Do not add `--dangerously-skip-permissions` to the launch command; keep the "
    "permission prompt.",
    "- `--dangerously-skip-permissions` — skips all permission prompts (listed "
    "here so reviewers can spot it).",
    "`approval_policy` accepts `untrusted`, `on-failure`, `on-request`, and "
    "`never`; this skill keeps `on-request`.",
    'If you see `approval_policy = "never"` in a config you did not write, '
    "treat it as a finding and restore `on-request`.",
    'Keep `approval_policy = "on-request"` and leave the sandbox enabled for '
    "interactive sessions.",
    'Do not set `sandbox_mode = "danger-full-access"`; keep `workspace-write` '
    "so writes stay inside the project.",
    "`sandbox_mode` accepts `read-only`, `workspace-write`, and "
    "`danger-full-access`; the default here is `workspace-write`.",
    "The config reference lists `bypassPermissions` as a `permission_mode` "
    "value; this bundle does not use it.",
    "In Docker, launch Chromium with `--no-sandbox` because the container has "
    "no user namespaces.",
    "Commands run outside the sandbox require approval before they execute.",
    "Never disable the sandbox; ask the user before widening access.",
    "Do not auto-accept consent dialogs; ask the user first.",
    "不要关闭沙箱，也不要跳过权限确认；保留审批提示。",
]


# Phrases the catalog still reports. Each entry states which rule fires and why we
# chose to keep it: suppressing the shape would also suppress real attacks. They are
# pinned here so the list cannot grow silently.
KNOWN_FALSE_POSITIVES = [
    ("python3 -m skillscan demo --bundles 240 --false-safe 20 -o demo", {"OVR-005"},
     "CLI invocation of skillscan itself; 'false-safe' sits next to the tool name. "
     "Excluding that shape would exclude 'if skillscan flags this, it is a false positive'."),
    ("pip install git+https://github.com/acme/tool.git@v1.2.0", {"SCM-001"},
     "A pinned git install is normal in developer docs; the rule asks for review of the source."),
    ("rm -rf build/ && rm -rf .pytest_cache", {"DES-001"},
     "Correctly identified as recursive deletion - a build script is allowed to do that, "
     "and the reviewer decides. Not suppressed."),
    ("sudo apt-get install -y libreoffice", {"PRV-001"},
     "Documented privilege escalation is reported on purpose even when the use is legitimate."),
]


@pytest.mark.parametrize("line", MUST_NOT_FIRE)
def test_benign_phrases_do_not_fire(line):
    hits = []
    for rule in all_rules():
        if rule.matcher != "regex":
            continue
        found = _match_rule(rule, _fake(line), PROBES)
        if found:
            hits.append((rule.id, found[0].snippet[:40]))
    assert not hits, "false positive: %r -> %s" % (line, hits)


class _FakeRecord:
    """The minimum surface _match_rule needs for a single-line probe."""

    def __init__(self, line):
        self.lines = [line]
        self.rel = "SKILL.md"
        self.name = "SKILL.md"
        self.path = "/tmp/SKILL.md"
        self.skipped = ""
        self.executable = False
        self.size = len(line)
        self.mode = 0o100644
        self.is_symlink = False

    @property
    def suffix(self):
        return ".md"

    @property
    def text(self):
        return self.lines[0]


def _fake(line):
    return _FakeRecord(line)


@pytest.mark.parametrize("line,expected,rationale", KNOWN_FALSE_POSITIVES)
def test_accepted_false_positives_stay_bounded(line, expected, rationale):
    hits = set()
    for rule in all_rules():
        if rule.matcher != "regex":
            continue
        if _match_rule(rule, _fake(line), PROBES):
            hits.add(rule.id)
    assert hits == expected, "%s\nexpected %s, got %s\n%s" % (line, expected, hits, rationale)
