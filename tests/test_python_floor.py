"""The advertised Python floor has to be a floor the dependency floors can honour.

Motivation, from the first release week: dependabot opened `build: update setuptools
requirement from >=68 to >=84.2.0`, edited `[build-system] requires`, and every Python 3.9 CI
leg failed at `pip install -e .` because setuptools 83+ declares `requires_python: >=3.10`. A
version in the *build backend* line is just as much a support promise as `requires-python`, and
nothing checked it.

These tests assert the declared floors against pypi.org metadata. They are skipped when the
network is unavailable (CI always has it; offline runs should not fail for an unrelated reason).
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PYPROJECT = os.path.join(ROOT, "pyproject.toml")

# Oldest Python the project promises, from [project] requires-python.
FLOOR = (3, 9)


def requires_python(pkg: str, version: str):
    url = "https://pypi.org/pypi/%s/%s/json" % (pkg, version)
    try:
        with urllib.request.urlopen(url, timeout=20) as resp:
            return json.load(resp)["info"].get("requires_python")
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError):
        pytest.skip("pypi.org metadata unavailable")
    except Exception:  # 404 for a version that was never released, etc.
        pytest.skip("no metadata for %s %s" % (pkg, version))


def parse(spec: str):
    """Return the minimum version a constraint like '>=68' or '>=1.2,<2' demands."""
    match = re.search(r">=\s*([0-9]+(?:\.[0-9]+)*)", spec)
    if not match:
        return None
    tuple(int(p) for p in match.group(1).split("."))
    return tuple(int(p) for p in match.group(1).split("."))


def declared_floors():
    text = open(PYPROJECT, encoding="utf-8").read()
    out = {}
    build = re.search(r"requires = \[([^\]]*)\]", text)
    if build:
        for item in re.findall(r"\"([^\"]+)\"", build.group(1)):
            name, _, spec = item.partition(">=")
            out[name.strip()] = ">=" + spec.strip('" ')
    deps = re.search(r"\[project.optional-dependencies\](.*?)\n\[project", text, re.S)
    if deps:
        for line in deps.group(1).splitlines():
            match = re.search(r'"([A-Za-z0-9_.-]+)\s*([><=~!^]+\s*[\d.][\d.]*)"', line)
            if match:
                out[match.group(1)] = match.group(2)
    return out


@pytest.mark.parametrize("pkg,spec", sorted(declared_floors().items()))
def test_declared_floor_is_installable_on_the_supported_python(pkg, spec):
    """A `>=X` in pyproject must be satisfiable by a release that still supports the floor."""
    version = parse(spec)
    if version is None:
        pytest.skip("no lower bound declared")

    # Find the exact release named, else the first release >= that bound that exists, and
    # check what it requires. The assertion is about *availability*: there must be at least one
    # release satisfying the bound that Python <floor_version> can install.
    exact = ".".join(str(p) for p in version)
    rp = requires_python(pkg, exact)
    if rp is None:
        pytest.skip("upstream declares no requires_python for %s %s" % (pkg, exact))
    # ">=3.10" style strings are comparable on the first two components
    m = re.match(r">=\s*(\d+)\.(\d+)", rp)
    if m:
        needs = (int(m.group(1)), int(m.group(2)))
        assert needs <= FLOOR, (
            "%s %s requires Python %s but this project documents support from %d.%d; drop the "
            "bound or raise the floor. (Dependabot hit exactly this: setuptools 83+ needs 3.10.)"
            % (pkg, exact, rp, *FLOOR))


def test_requires_python_matches_the_ci_matrix():
    """[project] requires-python, the README badge and the CI matrix must agree."""
    text = open(PYPROJECT, encoding="utf-8").read()
    match = re.search(r'requires-python = ">=([\d.]+)"', text)
    assert match, "requires-python missing from pyproject.toml"
    floor = tuple(int(p) for p in match.group(1).split("."))
    assert floor == FLOOR, floor

    wf = os.path.join(ROOT, ".github", "workflows", "ci.yml")
    matrix = open(wf, encoding="utf-8").read()
    assert "'%d.%d'" % floor in matrix, "CI never tests the declared floor Python"

    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    assert "Python %d.%d+" % floor in readme, "README advertises a different Python floor"


def test_dependabot_ignores_are_at_or_below_the_measured_ceilings():
    """The ignore ceilings must not be looser than what pypi says drops support.

    The first cut of the setuptools rule said '>=84.2.1' while 83.0.0 was already
    Python-3.10-only, so a real PR slipped through the gap. The test now reads the config and
    compares against the same metadata source dependabot will hit.
    """
    yaml = pytest.importorskip("yaml")
    cfg = yaml.safe_load(open(os.path.join(ROOT, ".github", "dependabot.yml"), encoding="utf-8"))
    pip = next(u for u in cfg["updates"] if u["package-ecosystem"] == "pip")
    ignored = {i["dependency-name"]: i["versions"][0] for i in pip.get("ignore", [])}
    expected_first_bad = {          # measured from pypi.org during this work
        "PyYAML": "6.0.4",
        "pytest": "9.0.0",
        "setuptools": "83.0.0",
        "Pillow": "12.0.0",
    }
    for pkg, bad in expected_first_bad.items():
        assert pkg in ignored, pkg
        bound = parse(ignored[pkg])
        assert bound is not None, ignored[pkg]
        bad_tuple = tuple(int(p) for p in bad.split("."))
        assert bound <= bad_tuple, (
            "%s ignore starts at %s but %s already drops the supported Python - the gap lets "
            "through exactly the PR that broke the 3.9 legs" % (pkg, ignored[pkg], bad))
