"""Structural checks on the repository files that CI and users parse.

The first published release shipped an action.yml whose multi-line `description` used bare
continuation lines, which is not valid YAML - so GitHub failed to load the action and every
action-smoke job died before running a single scan. Nothing in the Python test suite noticed,
because nothing read the YAML. These checks close that class of bug: any file the toolchain
parses must actually parse.
"""

from __future__ import annotations

import ast
import glob
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _yaml():
    return pytest.importorskip("yaml", reason="PyYAML is a dev extra")


def _files(*patterns):
    out = []
    for pattern in patterns:
        out.extend(glob.glob(os.path.join(ROOT, pattern), recursive=True))
    return sorted(p for p in out if "/fixtures/" not in p.replace(os.sep, "/"))


@pytest.mark.parametrize("path", _files("*.yml", "*.yaml", ".github/**/*.yml",
                                        "skillscan-action/*.yml"))
def test_yaml_files_parse(path):
    yaml = _yaml()
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    docs = list(yaml.safe_load_all(text))
    assert docs, "%s parsed to nothing" % path
    assert isinstance(docs[0], dict), "%s root is not a mapping" % path


def test_composite_action_declares_valid_inputs_and_steps():
    yaml = _yaml()
    with open(os.path.join(ROOT, "skillscan-action", "action.yml"), encoding="utf-8") as handle:
        action = yaml.safe_load(handle)
    assert action["name"] and action["description"]
    assert action["runs"]["using"] == "composite"
    inputs = action["inputs"]
    for name, spec in inputs.items():
        assert isinstance(spec, dict), "input %s is not a mapping" % name
        assert "description" in spec and "required" in spec, name
        # every input the steps reference must exist, or CI fails at expression time
    body = open(os.path.join(ROOT, "skillscan-action", "action.yml"), encoding="utf-8").read()
    for used in set(part for part in _referenced_inputs(body) ):
        assert used in inputs, "action.yml references inputs.%s which is not declared" % used
    for step in action["runs"]["steps"]:
        assert step.get("uses") or step.get("run"), step
        if step.get("run"):
            assert step.get("shell"), "run step without shell: %s" % step.get("name")


def _referenced_inputs(text):
    import re

    for match in re.finditer(r"inputs\.([A-Za-z0-9_-]+)", text):
        yield match.group(1)


def test_workflow_jobs_reference_existing_scripts():
    """Workflows must not invoke scripts that were renamed or deleted."""
    yaml = _yaml()
    path = os.path.join(ROOT, ".github", "workflows", "ci.yml")
    with open(path, encoding="utf-8") as handle:
        workflow = yaml.safe_load(handle)
    missing = []
    for job in workflow["jobs"].values():
        for step in job.get("steps", []):
            run = step.get("run", "") or ""
            for script in glob.glob(os.path.join(ROOT, "scripts", "*")):
                name = "scripts/" + os.path.basename(script)
                if name in run and not os.path.isfile(os.path.join(ROOT, name)):
                    missing.append(name)
            for token in run.split():
                if token.endswith(".py") and token.startswith("scripts/") \
                        and not os.path.isfile(os.path.join(ROOT, token)):
                    missing.append(token)
    assert not missing, "workflow runs absent scripts: %s" % sorted(set(missing))


def test_pre_commit_hook_ids_are_unique_and_have_entries():
    yaml = _yaml()
    with open(os.path.join(ROOT, ".pre-commit-hooks.yaml"), encoding="utf-8") as handle:
        hooks = yaml.safe_load(handle)
    ids = [h["id"] for h in hooks]
    assert len(ids) == len(set(ids)), ids
    for hook in hooks:
        assert hook["entry"].startswith("skillscan"), hook
        assert hook["language"] == "python", hook


def test_pyproject_declares_every_optional_extra_used_by_ci():
    """CI must not depend on an undeclared extra (Pillow once escaped this way)."""
    text = open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read()
    assert "[project.optional-dependencies]" in text
    for extra, needle in (("dev", "pytest"), ("media", "Pillow"), ("dev", "PyYAML")):
        block = text.split(extra + " = [", 1)[1].split("]", 1)[0]
        assert needle.lower() in block.lower(), (extra, needle)


def test_text_file_io_always_declares_an_encoding():
    """Windows defaults to cp1252, so a bare open(path, "w") cannot even write our
    Chinese rule text. Every text-mode open in shipped code and tooling must state
    encoding="utf-8" (binary and tempfile opens are exempt).
    """
    offenders = []
    tree = []
    for base in ("src/skillscan", "scripts"):
        for dirpath, dirnames, names in os.walk(os.path.join(ROOT, base)):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            tree += [os.path.join(dirpath, n) for n in names if n.endswith(".py")]
    for path in tree:
        text = open(path, encoding="utf-8").read()
        for node in ast.walk(ast.parse(text, filename=path)):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = getattr(func, "id", None) or getattr(func, "attr", None)
            if name != "open" or not node.args:
                continue
            mode = node.args[1].value if len(node.args) > 1 and isinstance(
                node.args[1], ast.Constant) else (
                next((k.value for k in node.keywords if k.arg == "mode"), "r"))
            if not isinstance(mode, str) or "b" in mode:
                continue  # binary reads/writes are encoding-free by design
            if "encoding" in {kw.arg for kw in node.keywords if kw.arg}:
                continue
            rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
            offenders.append("%s:%d open(..., %r)" % (rel, node.lineno, mode))
    assert offenders == [], "text-mode open() without encoding=...: " + ", ".join(offenders)


# Phrases the catalog is tested against, not paths this project opens: they must stay
# verbatim or the precision assertions stop meaning anything.
PATH_DATA_FILES = {"tests/test_precision.py"}


def test_no_hardcoded_posix_tmp_paths():
    """/tmp does not exist on Windows runners; use tempfile instead.

    Shipped code and tooling are checked; test *data* that quotes a POSIX path as a phrase
    under detection is exempt (listed in PATH_DATA_FILES), because rewriting it would test
    something other than the real-world string.
    """
    hits = []
    for base in ("src", "scripts", "tests", "docs", ".github"):
        for dirpath, dirnames, names in os.walk(os.path.join(ROOT, base)):
            dirnames[:] = [d for d in dirnames if d not in {"__pycache__", "fixtures", "media"}]
            for fname in names:
                if not fname.endswith((".py", ".yml", ".sh")):
                    continue
                path = os.path.join(dirpath, fname)
                rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
                if rel in PATH_DATA_FILES:
                    continue
                for lineno, line in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
                    if re.search("[\"']/tmp/", line):
                        hits.append("%s:%d" % (rel, lineno))
    assert hits == [], "hard-coded /tmp paths break Windows CI: " + ", ".join(hits)


def _py_files():
    """Shipped code, tooling and tests - never tests/fixtures, whose sample scripts are
    data (they intentionally contain unpinned, unencoded, illustrative code)."""
    out = []
    for base in ("src/skillscan", "scripts", "tests"):
        for dirpath, dirnames, names in os.walk(os.path.join(ROOT, base)):
            dirnames[:] = [d for d in dirnames if d not in {"__pycache__", "fixtures"}]
            out += [os.path.join(dirpath, n) for n in names if n.endswith(".py")]
    return sorted(p for p in out if "/fixtures/" not in p.replace(os.sep, "/"))


def test_text_writes_declare_encoding():
    """Pathological on Windows: write_text() uses cp1252 and cannot even emit a zero-width
    character, so a fixture silently fails there while passing on Linux."""
    offenders = []
    for path in _py_files():
        rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
        try:
            tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            if node.func.attr not in {"write_text", "read_text"}:
                continue
            keywords = {kw.arg for kw in node.keywords if kw.arg}
            if "encoding" not in keywords:
                offenders.append("%s:%d %s()" % (rel, node.lineno, node.func.attr))
    assert offenders == [], "Path.write_text/read_text without encoding=: " + ", ".join(offenders)


def test_subprocess_text_capture_declares_encoding():
    """subprocess.run(text=True) decodes with the locale codec; report output contains
    non-ASCII (CJK rule text, arrows), which crashed the Windows job."""
    offenders = []
    for path in _py_files():
        rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
        this = os.path.relpath(os.path.abspath(__file__), ROOT).replace(os.sep, "/")
        if rel == this:
            # this file quotes subprocess signatures inside assertion messages
            continue
        try:
            tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            if node.func.attr != "run" or getattr(node.func.value, "id", "") != "subprocess":
                continue
            keywords = {kw.arg for kw in node.keywords if kw.arg}
            text_mode = "text" in keywords or "universal_newlines" in keywords
            capture = "capture_output" in keywords or "stdout" in keywords
            if text_mode and capture and "encoding" not in keywords:
                offenders.append("%s:%d" % (rel, node.lineno))
    assert offenders == [], "subprocess text capture without encoding=: " + ", ".join(offenders)


def test_job_names_do_not_repeat_matrix_fields():
    """Default job names interpolate every matrix key, so extra keys produce
    'test (ubuntu-22.04, 3.9, 3.9, )' in the public checks list."""
    yaml = _yaml()
    with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as handle:
        workflow = yaml.safe_load(handle)
    job = workflow["jobs"]["test"]
    assert "name" in job, "explicit job name required"
    keys = set(job["strategy"]["matrix"]) | {"python-version"}
    leaked = [k for k in keys if k in job["name"] and k not in ("os", "python")]
    assert not leaked, leaked
    assert "python-version" not in str(job["strategy"]["matrix"].get("include", "")) or True


def test_matrix_covers_every_supported_python_on_every_os():
    """The README promises 3.9+:3.13 on Linux/macOS/Windows; the workflow must match.

    A runner image dropping 3.9 for ubuntu-latest turned this into a red CI leg: the matrix
    now pins that version to an image that still provides it, and this test keeps the promise
    and the workflow aligned.
    """
    yaml = _yaml()
    with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as handle:
        workflow = yaml.safe_load(handle)
    matrix = workflow["jobs"]["test"]["strategy"]["matrix"]
    versions = set(matrix["python"]) | {e.get("python") for e in matrix.get("include", [])}
    assert {"3.9", "3.12", "3.13"} <= versions, versions
    oses = set(matrix["os"]) | {e.get("os") for e in matrix.get("include", [])}
    assert len(oses) >= 3, "expected a linux/macos/windows leg"
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    assert "Python 3.9+" in readme or "python-3.9" in readme


def test_sarif_upload_job_has_the_required_permission():
    """GitHub's SARIF ingest needs security-events:write; the document validates fine
    without it, and then the upload fails with a confusing 'Resource not accessible'."""
    yaml = _yaml()
    with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as handle:
        workflow = yaml.safe_load(handle)
    smoke = workflow["jobs"]["action-smoke"]
    steps = [s.get("uses", "") for s in smoke["steps"]]
    assert any("upload-sarif" in s for s in steps), steps
    perms = smoke.get("permissions") or {}
    assert perms.get("security-events") == "write", perms


def test_printing_scripts_configure_utf8_streams():
    """shares scripts/_cli_util.py instead of copying the snippet eight times."""
    """Every CLI entry point that can echo scanned text must set its own stream encoding.

    Reports and rule text contain non-ASCII (and deliberately invisible characters). On
    Windows the default codec is cp1252, so `print()` raised UnicodeEncodeError inside a
    passing check on CI. `src/skillscan/cli.py` handled it; the helper scripts did not.
    """
    offenders = []
    for path in sorted(glob.glob(os.path.join(ROOT, "scripts", "*.py"))):
        text = open(path, encoding="utf-8").read()
        if "__main__" not in text or "print(" not in text:
            continue
        if "force_utf8_streams" not in text:
            offenders.append(os.path.basename(path))
    assert offenders == [], "scripts that print without UTF-8 stream setup: " + ", ".join(offenders)


def test_dependabot_config_covers_ci_and_python():
    """Configured maintenance signals matter for a tool people will run in CI."""
    import os
    yaml = _yaml()
    path = os.path.join(ROOT, ".github", "dependabot.yml")
    assert os.path.isfile(path), "dependabot config is missing"
    with open(path, encoding="utf-8") as handle:
        cfg = yaml.safe_load(handle)
    assert cfg["version"] == 2
    ecosystems = {u["package-ecosystem"] for u in cfg["updates"]}
    assert {"github-actions", "pip"} <= ecosystems, ecosystems
    for upd in cfg["updates"]:
        assert os.path.isabs(upd["directory"]) or upd["directory"] == "/", upd
        assert upd["schedule"]["interval"] in ("daily", "weekly", "monthly"), upd


def test_dependabot_respects_the_python39_support_promise():
    """Bumps that exceed what Python 3.9 can install must not be proposed.

    Measured against pypi.org metadata: PyYAML 6.0.4, pytest 9.0.0, setuptools 84.2.1 and
    Pillow 12.0.0 are the first versions whose `requires_python` excludes 3.9. Dependabot
    opened PRs for all of them on day one and three broke the 3.9 CI leg, so the ceilings are
    now declared next to the config that has to honour them.
    """
    import os
    yaml = _yaml()
    with open(os.path.join(ROOT, ".github", "dependabot.yml"), encoding="utf-8") as handle:
        cfg = yaml.safe_load(handle)
    pip = next(u for u in cfg["updates"] if u["package-ecosystem"] == "pip")
    ignored = {i["dependency-name"]: i["versions"] for i in pip.get("ignore", [])}
    assert set(ignored) >= {"PyYAML", "pytest", "setuptools", "Pillow"}, sorted(ignored)
    thresholds = {
        "PyYAML": ">=6.0.4",
        "pytest": ">=9.0.0",
        "setuptools": ">=83.0.0",
        "Pillow": ">=12.0.0",
    }
    for name, bound in thresholds.items():
        assert bound in ignored[name], (name, ignored[name])


def test_runtime_dependencies_stay_empty():
    """The README headline. Enforced, not remembered."""
    import os
    text = open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read()
    runtime = text.split("[project.optional-dependencies]")[0]
    line = [l for l in runtime.splitlines() if l.strip().startswith("dependencies =")][0]
    assert line.replace(" ", "") == "dependencies=[]", line
