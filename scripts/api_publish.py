#!/usr/bin/env python3
# skillscan:ignore-all -- this tool's whole job is an authenticated upload to
# api.github.com, so EXF-001 (token mention + network sink) and DES-005 ("git push"
# discussed in the docstring) are expected for it, and the token is read from the
# environment. The waiver is file-scoped and every waived file is named in the report,
# so this stays visible instead of quietly disappearing from the audit.
"""Publish a local git tree to GitHub through the REST API - no git transport needed.

Useful when `git push` cannot complete: restrictive egress, a TLS-intersecting proxy, a
sandbox with no SSH agent, or a mirror step inside CI. It uploads the content of a
revision as one commit and moves a branch, then optionally tags it. Full history is not
replayed (that is what `git push` is for); a squashed first release is normally what you
want here anyway.

    export GH_TOKEN=...            # fine-grained token, Contents: Read and write
    python3 scripts/api_publish.py OWNER repo main HEAD --tag v0.1.0
    python3 scripts/api_publish.py OWNER repo main HEAD --dry-run
    python3 scripts/api_publish.py OWNER repo main HEAD --verify-only

Two API behaviours this script exists to work around, learned the hard way:

1. `POST /repos/:r/git/trees` returns 409 "Git Repository is empty" on a brand-new
   repository, so the branch is seeded with the contents API first.
2. A tree entry may carry inline `content` with `encoding: base64`, but GitHub stores that
   string *as the file body* instead of decoding it - which silently replaces every source
   file with base64 text (99 of 100 blob SHAs mismatched on the first run). Files are
   therefore uploaded with `POST /git/blobs`, which does decode base64, and referenced by
   SHA. `--verify-only` re-checks every blob against `git ls-tree`.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
if __package__ in (None, ""):  # scripts are run as files, not imported
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _cli_util import force_utf8_streams  # noqa: E402


API = "https://api.github.com"
MAX_INLINE = 25 * 1024 * 1024
RETRIES = 4
MODES = ("100644", "100755", "120000")


class GitError(RuntimeError):
    """git refused to answer (not a repository, no commits, bad revision)."""


def sh(*args: str, cwd: str = "") -> str:
    """Run a git command.

    ``cwd`` matters: without it, every read resolves against whatever directory the caller
    happened to be in, so a verification step can report on the wrong repository entirely.
    Failures become GitError so callers can print one clear line instead of a traceback.
    """
    proc = subprocess.run(args, cwd=cwd or None, capture_output=True, text=True,
                      encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        raise GitError(" %s failed: %s" % (" ".join(args[:3]), proc.stderr.strip()[:160]))
    return proc.stdout


def api(token: str, method: str, path: str, body=None, *, dry: bool = False):
    """One REST call with backoff on the transient failures that actually happen."""
    url = path if path.startswith("http") else API + path
    data = None if body is None else json.dumps(body).encode()
    if dry:
        # a plan must not touch the network at all: no writes, and no reads either, so it
        # works without credentials and cannot be mistaken for a real run
        print("dry-run %s %s" % (method, url))
        return {"sha": "dry-run-sha", "object": {"sha": "dry-run-sha"}, "tree": []}
    last = ""
    for attempt in range(RETRIES):
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("Authorization", "Bearer " + token)
        request.add_header("Accept", "application/vnd.github+json")
        request.add_header("X-GitHub-Api-Version", "2022-11-28")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as exc:
            payload = exc.read().decode("utf-8", "replace")
            last = "%s %s -> HTTP %s %s" % (method, url, exc.code, payload[:180])
            transient = exc.code >= 500 or (exc.code in (403, 409, 422) and
                                            "rate limit" in payload.lower())
            if transient or (exc.code == 409 and attempt < RETRIES - 1):
                time.sleep(2 + attempt * 3)
                continue
            raise RuntimeError(last)
        except (urllib.error.URLError, TimeoutError) as exc:
            last = "%s %s -> %s" % (method, url, exc)
            time.sleep(2 + attempt * 3)
    raise RuntimeError(last)


def collect(rev: str, cwd: str = ""):
    """[(path, mode, bytes)] for every blob in the revision, read straight from git."""
    try:
        listing = sh("git", "ls-tree", "-r", "-z",
                     "--format=%(objecttype)\t%(objectmode)\t%(path)", rev, cwd=cwd)
    except (GitError, OSError) as exc:
        raise SystemExit("cannot read %s in %s: %s" % (rev, cwd or os.getcwd(), exc))
    entries = []
    for record in [r for r in listing.split("\0") if r]:
        kind, mode, rel = record.split("\t", 2)
        if kind != "blob":
            continue
        blob = subprocess.run(["git", "cat-file", "blob", "%s:%s" % (rev, rel)],
                              cwd=cwd or None, capture_output=True, check=True).stdout
        entries.append((rel, mode if mode in MODES else "100644", blob))
    return entries


def local_blobs(rev: str, cwd: str = ""):
    """{path: blob-sha} for the revision.

    `git ls-tree -r` lines are `<mode> <type> <sha>\t<path>` - reading field 0 as the type
    silently yields an empty map, which once made --verify-only report "0/0 verified, OK".
    An empty result is therefore treated as a hard error below, never as success.
    """
    try:
        listing = sh("git", "ls-tree", "-r", rev, cwd=cwd)
    except (GitError, OSError) as exc:
        print("cannot read %s in %s: %s" % (rev, cwd or os.getcwd(), exc), file=sys.stderr)
        return {}
    result = {}
    for line in listing.splitlines():
        meta, path = line.split("\t", 1)
        parts = meta.split()
        if len(parts) >= 3 and parts[1] == "blob":
            result[path] = parts[2]
    return result


def _local_tree(rev: str, cwd: str = ""):
    """{path: blob-sha} for the revision's tree."""
    return local_blobs(rev, cwd)




def guard_remote_drift(token, repo, branch, source, rev, allow=False, dry=False, api=None):
    """Refuse to overwrite remote-only work when publishing a whole tree.

    Returns (ok, message). Without the flag, any path the remote has and we lack blocks the
    publish: files added by dependabot or a teammate would otherwise vanish silently, and the
    exit status is what CI needs to notice.
    """
    if dry:
        return True, ""
    api = api or (lambda *a, **k: {"tree": []})
    listing = api(token, "GET", "/repos/%s/git/trees/%s?recursive=1" % (repo, branch))
    if "tree" not in listing:
        return True, ""
    remote = {e["path"]: e["sha"] for e in listing["tree"] if e.get("type") == "blob"}
    mine = local_blobs(rev, source)
    absent = sorted(set(remote) - set(mine))
    if not absent or allow:
        if absent and allow:
            return True, ("proceeding despite %d remote-only file(s): %s - these will be "
                          "REVERTED by this push" % (len(absent), ", ".join(absent[:6])))
        return True, ""
    return False, (
        "refusing to publish: the remote branch has %d file(s) this revision does not contain "
        "(%s). Pushing our tree would delete them. Reconcile first "
        "(git fetch <remote> <branch> && git merge) or pass --allow-remote-changes if this "
        "checkout is intentionally authoritative." % (len(absent), ", ".join(absent[:6])))

def verify(token: str, repo: str, branch: str, rev: str, cwd: str = "",
         dry: bool = False) -> int:
    """Compare every remote blob SHA against the local git object id."""
    expect = local_blobs(rev, cwd)
    if not expect:
        # an empty local list would make every comparison vacuously true, and a checker
        # that silently passes is worse than one that errors out
        print("local blob list is empty for %r in %s - refusing to report success"
              % (rev, cwd or os.getcwd()), file=sys.stderr)
        return 1
    remote = api(token, "GET", "/repos/%s/git/trees/%s?recursive=1" % (repo, branch),
                 dry=dry)
    if "tree" not in remote:
        print("could not read remote tree: %s" % json.dumps(remote)[:200], file=sys.stderr)
        return 1
    remotes = {e["path"]: e["sha"] for e in remote["tree"] if e["type"] == "blob"}
    if not remotes:
        print("remote tree has no blobs - branch %s is empty?" % branch, file=sys.stderr)
        return 1
    bad = sorted(p for p, sha in expect.items() if remotes.get(p) != sha)
    extra = sorted(set(remotes) - set(expect))
    print("blobs verified: %d/%d" % (len(expect) - len(bad), len(expect)))
    if extra:
        print("present on remote only: %s" % extra[:10])
    if bad:
        print("SHA MISMATCH (first 20): %s" % bad[:20], file=sys.stderr)
        return 1
    return 0


def main() -> int:
    force_utf8_streams()
    ap = argparse.ArgumentParser()
    ap.add_argument("owner")
    ap.add_argument("repo")
    ap.add_argument("branch", nargs="?", default="main")
    ap.add_argument("rev", nargs="?", default="HEAD")
    ap.add_argument("--tag", default="")
    ap.add_argument("--tag-message", default="")
    ap.add_argument("--message", default="")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--verify-only", action="store_true")
    ap.add_argument("--allow-remote-changes", action="store_true",
                    help="publish this tree even though the remote branch has changes we do not "
                         "have (reverts them; usually wrong)")
    ap.add_argument("--repo-dir", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    help="local git repository to read (default: this project)")
    args = ap.parse_args()

    repo = "%s/%s" % (args.owner, args.repo)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token and not args.dry_run:
        print("set GH_TOKEN (or GITHUB_TOKEN) first", file=sys.stderr)
        return 2
    source = os.path.abspath(args.repo_dir)
    if not os.path.isdir(os.path.join(source, ".git")) and not os.path.isfile(
            os.path.join(source, ".git")):
        print("%s is not a git repository" % source, file=sys.stderr)
        return 2

    if args.verify_only:
        return verify(token or "none", repo, args.branch, args.rev, source,
                      dry=args.dry_run)

    meta = api(token, "GET", "/repos/%s" % repo, dry=args.dry_run)
    print("repository: %s (default branch %s)" % (meta.get("full_name"), meta.get("default_branch")))

    # Guard: publishing a whole tree reverts any remote work this checkout does not contain.
    # This cost us two merged dependabot PRs on release day, because the local clone predated
    # them and nothing complained.
    ok, why = guard_remote_drift(token, repo, args.branch, source, args.rev,
                                allow=args.allow_remote_changes, dry=args.dry_run, api=api)
    if not ok:
        print(why, file=sys.stderr)
        return 1
    if why:
        print(why)

    files = collect(args.rev, source)
    print("%d files, %.2f MiB" % (len(files), sum(len(b) for _p, _m, b in files) / 1048576.0))

    # 1) an empty repository rejects create-tree, so bootstrap with one commit
    try:
        api(token, "GET", "/repos/%s/git/ref/heads/%s" % (repo, args.branch),
            dry=args.dry_run)
    except RuntimeError:
        seed = next((f for f in files if f[0] == "README.md"), files[0])
        print("seeding %s on %s" % (seed[0], args.branch))
        api(token, "PUT", "/repos/%s/contents/%s" % (repo, seed[0]), {
            "message": "Initial commit (%s)" % seed[0],
            "content": base64.b64encode(seed[2]).decode(),
            "branch": args.branch,
        }, dry=args.dry_run)

    # 2) blobs -> tree -> commit -> ref
    tree = []
    for index, (rel, mode, blob) in enumerate(files, 1):
        if len(blob) > MAX_INLINE:
            print("skip %s (exceeds GitHub's blob limit)" % rel, file=sys.stderr)
            continue
        made = api(token, "POST", "/repos/%s/git/blobs" % repo, {
            "content": base64.b64encode(blob).decode(), "encoding": "base64",
        }, dry=args.dry_run)
        tree.append({"path": rel, "mode": mode, "type": "blob", "sha": made["sha"]})
        if index % 25 == 0 or index == len(files):
            print("  blobs %d/%d" % (index, len(files)))

    root = api(token, "POST", "/repos/%s/git/trees" % repo, {"tree": tree}, dry=args.dry_run)
    print("tree: %s" % root["sha"])

    parents = []
    try:
        current = api(token, "GET", "/repos/%s/git/ref/heads/%s" % (repo, args.branch),
                      dry=args.dry_run)
        parents = [current["object"]["sha"]]
        print("branch head: %s" % parents[0][:8])
    except RuntimeError:
        print("branch %s is new" % args.branch)

    message = args.message or sh("git", "log", "-1", "--pretty=%B", args.rev,
                                 cwd=source).strip()
    commit = api(token, "POST", "/repos/%s/git/commits" % repo, {
        "message": message,
        "tree": root["sha"],
        "parents": parents,
        "author": {"name": os.environ.get("GIT_AUTHOR_NAME", "skillscan release"),
                   "email": os.environ.get("GIT_AUTHOR_EMAIL", "release@localhost"),
                   "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
    }, dry=args.dry_run)
    sha = commit["sha"]
    print("commit: %s" % sha)

    if parents:
        api(token, "PATCH", "/repos/%s/git/refs/heads/%s" % (repo, args.branch),
            {"sha": sha, "force": False}, dry=args.dry_run)
    else:
        try:
            api(token, "POST", "/repos/%s/git/refs" % repo,
                {"ref": "refs/heads/" + args.branch, "sha": sha}, dry=args.dry_run)
        except RuntimeError as exc:
            if "already exists" not in str(exc):
                raise
            api(token, "PATCH", "/repos/%s/git/refs/heads/%s" % (repo, args.branch),
                {"sha": sha, "force": False}, dry=args.dry_run)
            print("existing branch %s fast-forwarded" % args.branch)
    print("refs/heads/%s -> %s" % (args.branch, sha[:8]))

    if args.tag:
        tag = api(token, "POST", "/repos/%s/git/tags" % repo, {
            "tag": args.tag,
            "message": args.tag_message or ("release " + args.tag),
            "object": sha, "type": "commit",
            "tagger": {"name": os.environ.get("GIT_COMMITTER_NAME", "skillscan release"),
                       "email": os.environ.get("GIT_COMMITTER_EMAIL", "release@localhost"),
                       "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
        }, dry=args.dry_run)
        # a re-publish must be idempotent: create the tag, or move it if it already
        # exists (a leftover from an earlier attempt should not abort the release)
        try:
            api(token, "POST", "/repos/%s/git/refs" % repo,
                {"ref": "refs/tags/" + args.tag, "sha": tag["sha"]}, dry=args.dry_run)
        except RuntimeError as exc:
            if "already exists" not in str(exc):
                raise
            api(token, "PATCH", "/repos/%s/git/refs/tags/%s" % (repo, args.tag),
                {"sha": tag["sha"], "force": True}, dry=args.dry_run)
            print("existing tag %s moved" % args.tag)
        print("tag %s -> %s" % (args.tag, tag["sha"][:8]))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
