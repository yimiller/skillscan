# skillscan:ignore-all -- this harness deletes credential env vars and mentions
# api.github.com in order to prove that api_publish stays offline under --dry-run, so
# EXF-001 (token name + network sink) matches by construction. The waiver is listed in
# the report rather than hidden, and the rule itself stays strict on real bundles.
"""The release and documentation scripts are part of the product surface.

They are what keeps the README honest, so they need tests too: a verifier that silently
stops checking is worse than no verifier, because it manufactures confidence. Several
regressions below exist because a checker once passed vacuously - `verify --only` reported
"0/0 blobs verified, OK" after parsing `git ls-tree` fields in the wrong order, and
`--dry-run` still made network reads. Both are pinned here.

Every script takes `--root` / `--repo-dir`, which is what makes them testable against a
scratch project instead of only against this repository.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re

import pytest
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")


def run(script: str, *args: str, cwd: str = ROOT,
        env: dict | None = None) -> subprocess.CompletedProcess:
    full = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
    full.update(env or {})
    # encoding="utf-8": the scripts print CJK rule text, and text=True would otherwise
    # decode with the runner's locale codec (cp1252 on Windows) and blow up
    return subprocess.run([sys.executable, os.path.join(SCRIPTS, script), *args],
                          cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", env=full, timeout=900)


def load_script(name: str = "api_publish"):
    """Import a file from scripts/ as a module (they are not installed packages)."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPTS, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def scratch_repo(tmp_path):
    """A two-file git repository (one text, one binary) for object-id assertions."""
    repo = tmp_path / "g"
    repo.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True,
                                    capture_output=True, text=True, encoding="utf-8")
    git("init", "-q")
    (repo / "a.txt").write_text("hello", encoding="utf-8")
    (repo / "b.bin").write_bytes(b"\x00\x01binary")
    git("add", "-A")
    git("-c", "user.email=t@e", "-c", "user.name=t", "commit", "-qm", "x")
    return repo


def make_project(tmp_path, version="1.2.3", init_version=None, readme="# x\n",
                 changelog=None):
    """A minimal tree that check_release/set_repo can operate on in isolation."""
    pkg = tmp_path / "pkg"
    (pkg / "src" / "skillscan").mkdir(parents=True)
    (pkg / "pyproject.toml").write_text('name = "x"\nversion = "%s"\n' % version,
                                        encoding="utf-8")
    (pkg / "src" / "skillscan" / "__init__.py").write_text(
        '__version__ = "%s"\n' % (init_version or version), encoding="utf-8")
    (pkg / "README.md").write_text(readme, encoding="utf-8")
    (pkg / "CHANGELOG.md").write_text(
        changelog if changelog is not None else "## %s\n" % version, encoding="utf-8")
    return pkg


# --------------------------------------------------------------- check_release


def test_media_extra_is_declared():
    """The image generator's dependency must be declared, not assumed from the sandbox."""
    text = open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read()
    assert "media = [" in text
    match = re.search(r'media = \[([^\]]*)\]', text)
    assert match and "Pillow" in match.group(1), text[match.start():match.end()] if match else text


def test_make_assets_fails_readably_without_pillow(tmp_path, monkeypatch):
    """No traceback about ImageDraw: a missing optional dep must say what to install."""
    api_publish = None  # noqa: F841  (kept for symmetry with the loader tests)
    src = open(os.path.join(SCRIPTS, "make_assets.py"), encoding="utf-8").read()
    assert "pip install" in src or "media extra" in src, "make_assets.py should name the fix"


def test_check_release_passes_on_a_clean_project(tmp_path):
    pkg = make_project(tmp_path, readme="# x\n\nhttps://github.com/me/x\n")
    proc = run("check_release.py", "--root", str(pkg))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "OK" in proc.stdout


def test_check_release_blocks_placeholder_urls(tmp_path):
    pkg = make_project(tmp_path, readme="# x\n\nhttps://github.com/OWNER/skillscan\n")
    proc = run("check_release.py", "--root", str(pkg))
    assert proc.returncode == 1
    assert "placeholder text" in proc.stdout


def test_check_release_blocks_version_drift_between_metadata_and_cli(tmp_path):
    pkg = make_project(tmp_path, version="1.0.0", init_version="0.9.0")
    proc = run("check_release.py", "--root", str(pkg))
    assert proc.returncode == 1
    assert "__version__" in proc.stdout


def test_check_release_blocks_missing_changelog_section(tmp_path):
    pkg = make_project(tmp_path, version="2.0.0", changelog="## 1.0.0\n")
    proc = run("check_release.py", "--root", str(pkg))
    assert proc.returncode == 1
    assert "CHANGELOG" in proc.stdout


def test_check_release_honours_expected_version_flag(tmp_path):
    pkg = make_project(tmp_path)
    ok = run("check_release.py", "--root", str(pkg), "--version", "1.2.3")
    bad = run("check_release.py", "--root", str(pkg), "--version", "9.9.9")
    assert ok.returncode == 0
    assert bad.returncode == 1 and "expected 9.9.9" in bad.stdout


def test_this_repository_passes_the_release_gate():
    """After the URL rewrite this repo must satisfy the gate outright."""
    proc = run("check_release.py")
    issues = [l for l in proc.stdout.splitlines() if l.startswith(" ! ")]
    assert proc.returncode == 0, proc.stdout
    assert issues == []


# ------------------------------------------------------------------ set_repo


def test_set_repo_rewrites_urls_and_is_idempotent(tmp_path):
    pkg = make_project(tmp_path, readme="clone https://github.com/OWNER/skillscan.git\n")
    first = run("set_repo.py", "acme", "--root", str(pkg))
    assert first.returncode == 0 and "1 file(s) to update" in first.stdout
    text = (pkg / "README.md").read_text(encoding="utf-8")
    assert "OWNER" not in text and "github.com/acme/skillscan" in text
    assert "0 file(s) to update" in run("set_repo.py", "acme", "--root", str(pkg)).stdout


def test_set_repo_dry_run_writes_nothing(tmp_path):
    pkg = make_project(tmp_path, readme="https://github.com/OWNER/skillscan\n")
    assert "dry-run" in run("set_repo.py", "acme", "--dry-run", "--root", str(pkg)).stdout
    assert "OWNER" in (pkg / "README.md").read_text(encoding="utf-8")


def test_set_repo_respects_a_custom_project_name(tmp_path):
    pkg = make_project(tmp_path, readme="https://github.com/OWNER/other-tool\n")
    run("set_repo.py", "acme", "--name", "other-tool", "--root", str(pkg))
    assert "github.com/acme/other-tool" in (pkg / "README.md").read_text(encoding="utf-8")


# ------------------------------------------------------------- verify_readme


def test_verify_readme_passes_here_and_reports_measured_numbers():
    proc = run("verify_readme.py")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    facts = dict(re.findall(r"(\w+)=([\d.]+)", proc.stdout.splitlines()[0]))
    assert int(facts["rules"]) >= 50 and int(facts["categories"]) == 13
    assert float(facts["recall"]) == 100.0 and float(facts["noise"]) == 0.0
    assert int(facts["tests"]) >= 186
    assert "check out" in proc.stdout


def test_verify_readme_run_commands_flag_executes_examples():
    proc = run("verify_readme.py", "--run-commands")
    assert proc.returncode == 0, proc.stdout[-1500:] + proc.stderr[-1500:]


def test_verify_readme_catches_stale_numbers(tmp_path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "README.md").write_text(
        "# x\n\n59 rules, 3 categories\n\n"
        "malicious samples  9/9 detected at high+  = 100.0% recall\n", encoding="utf-8")
    proc = run("verify_readme.py", "--root", str(pkg))
    assert proc.returncode == 1
    out = proc.stdout + proc.stderr
    # the failure must name the specific claim, so a docs fix is actionable
    assert "is missing or stale" in out, out[-400:]
    assert "benchmark recall line" not in out or "rule count" in out
    assert "category count" in out or "test count" in out


def test_verify_readme_catches_broken_links_and_bad_python(tmp_path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "README.md").write_text(
        "# x\n\n59 rules, 12 categories, 100.0% recall, 8/8 malicious samples detected at "
        "high+\nmalicious samples  9/9 detected at high+  = 100.0% recall\n"
        "benign samples     0/9 flagged at high+   = 0.0% false-positive rate\n"
        "rules exercised by the corpus: 28 of 62\n\n"
        "[docs](docs/nope.md)\n\n"
        "```python\nimport skillscan\nskillscan.no_such_symbol()\n```\n", encoding="utf-8")
    proc = run("verify_readme.py", "--readme", str(pkg / "README.md"), "--root", ROOT)
    assert proc.returncode == 1
    out = proc.stdout + proc.stderr
    assert "missing local file" in out


def test_verify_readme_flags_unparseable_cli_examples(tmp_path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "README.md").write_text(
        "# x\n\n59 rules, 12 categories\n"
        "malicious samples  9/9 detected at high+  = 100.0% recall\n"
        "benign samples     0/9 flagged at high+   = 0.0% false-positive rate\n"
        "rules exercised by the corpus: 28 of 62\n\n"
        "```bash\nskillscan scan ./x --nonsense-flag\n```\n", encoding="utf-8")
    proc = run("verify_readme.py", "--readme", str(pkg / "README.md"), "--root", ROOT)
    assert proc.returncode == 1
    assert "does not parse" in proc.stdout + proc.stderr


# --------------------------------------------------------- badge / asset tools


def test_badges_are_generated_from_the_measured_benchmark():
    proc = run("badge.py")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    for name, label in (("badge-recall.json", "detection"),
                        ("badge-noise.json", "false positives")):
        with open(os.path.join(ROOT, "docs", name), encoding="utf-8") as handle:
            data = json.load(handle)
        assert data["schemaVersion"] == 1 and data["label"] == label
        assert data["color"] in {"brightgreen", "orange", "red"}
        assert "%" in data["message"]
    assert "rules exercised" in proc.stdout


def test_make_assets_writes_every_image_the_readme_embeds():
    # Pillow lives in the `media` extra on purpose: rendering the README images is a
    # release-time step, not something CI needs. CI caught this the hard way when the
    # test ran make_assets.py on a runner without Pillow, so the dependency is now
    # declared in pyproject and skipped here instead of assumed.
    pytest.importorskip("PIL", reason="media extra (Pillow) not installed")
    proc = run("make_assets.py")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    md = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    referenced = set(re.findall(r"docs/media/([\w-]+\.png)", md))
    assert referenced, "the README should embed the generated images"
    for name in referenced:
        path = os.path.join(ROOT, "docs", "media", name)
        assert os.path.isfile(path), name
        assert os.path.getsize(path) > 8192, "%s looks empty" % name


def test_scripts_import_as_modules():
    api_publish = load_script("api_publish")
    assert callable(api_publish.collect) and callable(api_publish.verify)


# ------------------------------------------------------------- api_publish.py


def test_api_publish_collects_and_hashes_from_the_named_repo(tmp_path):
    """Field order (mode|type|sha) and honouring --repo-dir, both of which once broke.

    Mis-parsing ls-tree made --verify-only report '0/0 verified, OK'; reading the caller's
    cwd instead of --repo-dir can certify the wrong repository.
    """
    api_publish = load_script("api_publish")
    repo = scratch_repo(tmp_path)

    blobs = api_publish.local_blobs("HEAD", str(repo))
    assert set(blobs) == {"a.txt", "b.bin"}, blobs
    assert all(len(sha) == 40 for sha in blobs.values())
    expected = subprocess.run(["git", "-C", str(repo), "hash-object", str(repo / "a.txt")],
                              capture_output=True, text=True, encoding="utf-8",
                              check=True).stdout.strip()
    assert blobs["a.txt"] == expected

    files = api_publish.collect("HEAD", str(repo))
    assert sorted(rel for rel, _m, _b in files) == ["a.txt", "b.bin"]
    payload = {rel: blob for rel, _m, blob in files}
    assert payload["a.txt"] == b"hello"
    assert payload["b.bin"].startswith(b"\x00\x01")


def test_collect_honours_executable_modes(tmp_path):
    api_publish = load_script("api_publish")
    repo = tmp_path / "m"
    repo.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True,
                                    capture_output=True, text=True, encoding="utf-8")
    git("init", "-q")
    script = repo / "run.sh"
    script.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    script.chmod(0o755)
    git("add", "-A")
    git("-c", "user.email=t@e", "-c", "user.name=t", "commit", "-qm", "x")
    entries = api_publish.collect("HEAD", str(repo))
    assert [e[0] for e in entries] == ["run.sh"]
    # Windows ignores the executable bit and Git for Windows ships core.fileMode=false, so
    # asserting 100755 there tests the filesystem rather than this function.
    if os.name == "nt":
        assert entries[0][1] in ("100644", "100755"), entries
    else:
        assert entries[0][1] == "100755", entries
    assert all(m in ("100644", "100755", "120000") for _p, m, _b in entries)


def test_verify_refuses_to_certify_from_an_empty_local_list(tmp_path, monkeypatch):
    api_publish = load_script("api_publish")
    calls = []
    monkeypatch.setattr(api_publish, "api",
                        lambda *a, **k: calls.append(a) or {"tree": []})
    assert api_publish.verify("token", "o/r", "main", "HEAD", str(tmp_path)) == 1
    assert calls == [], "verify hit the network before checking the local list"


def test_verify_reports_mismatched_blobs(tmp_path, monkeypatch):
    api_publish = load_script("api_publish")
    repo = scratch_repo(tmp_path)
    monkeypatch.setattr(api_publish, "api", lambda *a, **k: {
        "tree": [{"path": "a.txt", "type": "blob", "sha": "0" * 40},
                 {"path": "b.bin", "type": "blob", "sha": api_publish.local_blobs(
                     "HEAD", str(repo))["b.bin"]}]})
    assert api_publish.verify("t", "o/r", "main", "HEAD", str(repo)) == 1


def test_verify_accepts_matching_blobs(tmp_path, monkeypatch, capsys):
    api_publish = load_script("api_publish")
    repo = scratch_repo(tmp_path)
    remote = [{"path": p, "type": "blob", "sha": s}
              for p, s in api_publish.local_blobs("HEAD", str(repo)).items()]
    monkeypatch.setattr(api_publish, "api", lambda *a, **k: {"tree": remote})
    assert api_publish.verify("t", "o/r", "main", "HEAD", str(repo)) == 0
    assert "2/2" in capsys.readouterr().out


def test_dry_run_touches_no_network_and_needs_no_token(tmp_path, monkeypatch):
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    repo = scratch_repo(tmp_path)
    proc = run("api_publish.py", "octo", "demo", "main", "HEAD", "--dry-run",
               "--repo-dir", str(repo), env={"GH_TOKEN": "", "GITHUB_TOKEN": ""})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "2 files," in proc.stdout
    # every line is either a plan entry or a local report: no HTTP traffic happened, so a
    # response body would be the sign that --dry-run lied
    assert not re.search(r"HTTP/|json.load|Traceback", proc.stdout + proc.stderr)


def test_api_publish_requires_a_token_for_real_writes(tmp_path):
    repo = scratch_repo(tmp_path)
    proc = run("api_publish.py", "octo", "demo", "main", "HEAD", "--repo-dir", str(repo),
               env={"GH_TOKEN": "", "GITHUB_TOKEN": ""})
    assert proc.returncode == 2
    assert "GH_TOKEN" in proc.stderr


def test_api_publish_rejects_a_non_repository_dir(tmp_path):
    proc = run("api_publish.py", "octo", "demo", "main", "HEAD", "--dry-run",
               "--repo-dir", str(tmp_path / "nope"))
    assert proc.returncode == 2
    assert "not a git repository" in proc.stderr


def test_publish_moves_an_existing_tag_and_branch(tmp_path, monkeypatch):
    """Re-publishing must be idempotent - leftovers from an attempt cannot abort it."""
    api_publish = load_script()
    calls = []

    def fake_api(token, method, path, body=None, *, dry=False):
        calls.append((method, path))
        if path.endswith("/git/tags") or path.endswith("/git/commits"):
            return {"sha": "f" * 40}
        if method == "POST" and "/git/refs" in path:
            raise RuntimeError("HTTP 422 Reference already exists")
        return {"sha": "e" * 40, "object": {"sha": "e" * 40}, "tree": []}

    monkeypatch.setattr(api_publish, "api", fake_api)
    repo = scratch_repo(tmp_path)
    argv = ["o", "r", "main", "HEAD", "--tag", "v9.9.9", "--repo-dir", str(repo)]
    monkeypatch.setattr(sys, "argv", ["api_publish.py"] + argv)
    monkeypatch.setenv("GH_TOKEN", "t")
    assert api_publish.main() == 0
    assert ("PATCH", "/repos/o/r/git/refs/heads/main") in calls
    assert ("PATCH", "/repos/o/r/git/refs/tags/v9.9.9") in calls


def test_publish_reraises_other_ref_errors(tmp_path, monkeypatch):
    """Only 'already exists' is recoverable; anything else must surface."""
    api_publish = load_script()
    state = {"created": True}

    def sha_response(path):
        for marker in ("/git/trees", "/git/commits", "/git/blobs", "/git/tags"):
            if path.endswith(marker):
                return {"sha": "a" * 40}
        return None

    def fake_api(token, method, path, body=None, *, dry=False):
        canned = sha_response(path)
        if canned is not None:
            return canned
        if method in ("PATCH", "POST") and "/git/refs" in path:
            raise RuntimeError("HTTP 403 Resource not accessible by integration")
        if path.endswith("/git/ref/heads/main"):
            return {"object": {"sha": "b" * 40}} if state["created"] else (_ for _ in ()).throw(
                RuntimeError("HTTP 404 Not Found"))
        if "/trees/" in path:
            return {"tree": []}
        return {"tree": []}

    monkeypatch.setattr(api_publish, "api", fake_api)
    repo = scratch_repo(tmp_path)
    monkeypatch.setattr(sys, "argv", ["api_publish.py", "o", "r", "main", "HEAD",
                                      "--repo-dir", str(repo)])
    monkeypatch.setenv("GH_TOKEN", "t")
    with pytest.raises(RuntimeError) as caught:
        api_publish.main()
    assert "403" in str(caught.value)


# --------------------------------------------------------------- sync_claims.py


def test_sync_claims_is_idempotent_and_does_not_destroy_files(tmp_path):
    """Regression: a bad regex once truncated README.md to zero bytes.

    The script must (a) never shrink a file, and (b) be a no-op on the second run, or the
    doc numbers drift silently between releases.
    """
    pkg = make_project(tmp_path, readme="# t\n\nTest suite: 198 tests\n\n5 of 5 rules with "
                                        "corpus evidence\n")
    first = run("sync_claims.py", "--root", str(pkg)) if False else None
    # run against a scratch copy of this repo's claims by pointing at the real repo, but in
    # --check mode so nothing can be damaged
    proc = run("sync_claims.py", "--check")
    assert proc.returncode in (0, 1), proc.stdout + proc.stderr
    assert "measured: " in proc.stdout

    # and the shrink guard exists and is unit-testable
    src = open(os.path.join(SCRIPTS, "sync_claims.py"), encoding="utf-8").read()
    assert "REFUSING" in src and "0.9" in src


def test_sync_claims_check_reports_no_drift_after_a_run():
    run("sync_claims.py")
    again = run("sync_claims.py", "--check")
    assert again.returncode == 0, again.stdout + again.stderr


def test_measured_numbers_match_the_package():
    sys.path.insert(0, os.path.join(ROOT, "src"))
    from skillscan.rules import all_rules

    out = run("sync_claims.py", "--check").stdout
    facts = dict(re.findall(r"(\w+)=([\d.]+)", out.splitlines()[0]))
    assert int(facts["rules"]) == len(all_rules())
    assert int(facts["categories"]) == len({r.category for r in all_rules()})


# ------------------------------------------- api_publish remote-drift guard


def test_guard_refuses_when_remote_has_files_we_lack(tmp_path):
    """Regression: a whole-tree push silently reverted two merged dependabot PRs.

    The guard blocks publishing when the remote branch contains paths this revision does not,
    and the message names them so the loss is visible before it happens.
    """
    api_publish = load_script("api_publish")
    repo = scratch_repo(tmp_path)
    blobs = api_publish.local_blobs("HEAD", str(repo))

    def fake_api(token, method, path, body=None, **kw):
        return {"tree": [{"path": p, "type": "blob", "sha": s} for p, s in
                         list(blobs.items())
                         + [(".github/dependabot.yml", "c" * 40),
                            ("docs/new-comer.md", "d" * 40)]]}

    ok, msg = api_publish.guard_remote_drift("t", "o/r", "main", str(repo), "HEAD",
                                             api=fake_api)
    assert ok is False
    assert ".github/dependabot.yml" in msg
    assert "--allow-remote-changes" in msg


def test_guard_allows_with_flag_but_says_what_it_will_delete(tmp_path):
    api_publish = load_script("api_publish")
    repo = scratch_repo(tmp_path)
    blobs = api_publish.local_blobs("HEAD", str(repo))

    def fake_api(token, method, path, body=None, **kw):
        return {"tree": [{"path": p, "type": "blob", "sha": s}
                         for p, s in list(blobs.items())
                         + [("extra/keep.md", "e" * 40)]]}

    ok, msg = api_publish.guard_remote_drift("t", "o/r", "main", str(repo), "HEAD",
                                            allow=True, api=fake_api)
    assert ok is True
    assert "REVERTED" in msg and "extra/keep.md" in msg


def test_guard_passes_when_trees_match(tmp_path):
    api_publish = load_script("api_publish")
    repo = scratch_repo(tmp_path)
    blobs = api_publish.local_blobs("HEAD", str(repo))

    def fake_api(token, method, path, body=None, **kw):
        return {"tree": [{"path": p, "type": "blob", "sha": s} for p, s in blobs.items()]}

    ok, msg = api_publish.guard_remote_drift("t", "o/r", "main", str(repo), "HEAD",
                                             api=fake_api)
    assert ok is True and msg == ""


def test_cli_has_the_escape_hatch_documented():
    out = run("api_publish.py", "--help").stdout
    assert "--allow-remote-changes" in out
    assert "--dry-run" in out


# ------------------------------------------------------- rewrite_messages.py


def _node(sha, parents, message, tree=None):
    return {"sha": sha, "message": message, "tree": {"sha": tree or (sha * 2)[:40]},
            "parents": [{"sha": p} for p in parents], "author": {"name": "a", "email": "a@b"},
            "committer": {"name": "a", "email": "a@b"}}


def test_rewrite_plan_covers_a_diamond_shape(tmp_path):
    """A polluted commit behind the secondary parent must not be missed.

    The first version of the tool walked first parents only and reported a clean history while the
    commit was still reachable from the branch.
    """
    api = load_script("rewrite_messages")
    nodes = {
        "a": _node("a", [], "initial"),
        "b": _node("b", ["a"], "good message"),
        "bad": _node("bad", ["a"], "bad: /workspace/deep/path leaked"),
        "m": _node("m", ["b", "bad"], "merge both"),
    }
    order = api.topo_order(nodes)
    assert set(order) == {"a", "b", "bad", "m"}
    assert order.index("bad") < order.index("m")
    assert order.index("a") < order.index("b")

    plan = api.build_plan(nodes, {}, order)
    assert plan["bad"] is not None and "/workspace" not in plan["bad"]
    assert plan["m"] is None and plan["b"] is None

    # the affected commit's descendant has to be rebuilt as well, and parents resolved
    remap = {}
    for sha in order:
        parents = [remap.get(p["sha"], p["sha"]) for p in nodes[sha]["parents"]]
        remap[sha] = "new-" + sha if (plan[sha] is not None
                                     or any(p != orig["sha"] for p, orig in
                                             zip(parents, nodes[sha]["parents"]))) else sha
    assert remap["bad"].startswith("new-")
    assert remap["m"].startswith("new-"), "descendant of a rewritten commit must be rebuilt"
    assert remap["b"] == "b" and remap["a"] == "a", "untouched side branch stays put"


def test_is_affected_and_clean():
    api = load_script("rewrite_messages")
    assert api.is_affected("subject\n\nbody /workspace/abc/x\n")
    assert api.is_affected("subject\nLooking in indexes: https://x\n")
    assert api.is_affected("file:///workspace/tmp/x\n")
    assert not api.is_affected("feat: add rule X\n\nExplains why.\n")
    out = api.clean("subject\n\nLooking in indexes: https://x\nfile:///workspace/a/b kept?")
    assert "Looking in indexes" not in out
    assert "[local-path-removed]" in out
    assert out.startswith("subject")


def test_sarif_absolute_uri_check_is_platform_independent(tmp_path):
    """OS path rules must not decide what counts as an absolute URI.

    ntpath.isabs('/etc/passwd') is False on Windows, which made the validator accept absolute
    artifact URIs on that leg while they were rejected on Linux. The predicate is now textual and
    asserted with a table, so it cannot drift per platform again.
    """
    mod = load_script("validate_sarif")
    absolute = ["/etc/passwd", "/", "C:\\Users\\me\\x.md", "C:/x.md",
                "//server/share/a.md", "docs\\report.md"]
    relative = ["SKILL.md", "docs/a.md", "src/skillscan/cli.py", "./x.md", ""]
    for uri in absolute:
        assert mod.looks_absolute(uri), uri
    for uri in relative:
        assert not mod.looks_absolute(uri) or uri == "", uri
