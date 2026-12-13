#!/usr/bin/env python3
# skillscan:ignore-all -- like scripts/api_publish.py, this tool's whole job is an
# authenticated call to api.github.com, so EXF-001 (token name + network sink in one file) is
# structural rather than a finding. The token is read from the environment only, nothing local
# is uploaded, and the file-level waiver keeps this visible in every report.
"""Repair commit messages on GitHub without touching any tree object.

Two commits were created from shell-quoted strings where the message contained backticks, so
the shell substituted the output of `pip install` into the message - leaking local sandbox
paths into the public history. This script rebuilds the affected commits through the git data
API, changing only the message text, keeping tree/parents/author/committer/dates identical,
then moves the branch and tag.

It refuses to run unless every commit between the branch head and the oldest affected commit is
reachable, and prints a before/after tree comparison so a mistake is visible immediately.

    python3 scripts/rewrite_messages.py <owner/repo> <branch> --dry-run
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

if __package__ in (None, ""):  # scripts run as files, not imports
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _cli_util import force_utf8_streams  # noqa: E402

API = "https://api.github.com"
NOISE = re.compile(
    r"^(Looking in indexes:|Obtaining file:|  Installing build dependencies|"
    r"  Checking if build backend|  Getting requirements to build|"
    r"  Preparing editable metadata|  Building wheel for|  Created wheel for|"
    r"  Stored in directory:|Successfully built|Building wheels for collected|"
    r"/usr/bin/bash:|pip install --quiet)")
PATHS = re.compile(r"/workspace/[0-9a-f-]{20,}[^\s\"']*|/tmp/pip-ephem-\S+|file:///workspace\S+")


def gh(token: str, method: str, path: str, body=None):
    url = path if path.startswith("http") else API + path
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Accept", "application/vnd.github+json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        sys.exit("git hub API %s %s -> %s %s" % (method, url, exc.code,
                                                 exc.read().decode("utf-8", "replace")[:300]))


def clean(message: str):
    """Drop shell-substituted command output, keeping the real message body."""
    lines = message.split("\n")
    out = []
    for line in lines:
        if NOISE.match(line.strip()):
            continue
        out.append(PATHS.sub("[local-path-removed]", line))
    text = "\n".join(out).strip("\n")
    return text


def affected(message: str) -> bool:
    return bool(PATHS.search(message)) or any(
        NOISE.match(l.strip()) for l in message.split("\n") if l)


def main() -> int:
    force_utf8_streams()
    ap = argparse.ArgumentParser()
    ap.add_argument("repo")
    ap.add_argument("branch", nargs="?", default="main")
    ap.add_argument("--tag", default="")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--messages", default="",
                    help="JSON map of current commit sha prefix -> full replacement message")
    args = ap.parse_args()

    overrides = {}
    if args.messages:
        overrides = json.load(open(args.messages, encoding="utf-8"))

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        sys.exit("set GH_TOKEN")

    head = gh(token, "GET", "/repos/%s/git/ref/heads/%s" % (args.repo, args.branch))["object"]["sha"]

    # collect the ancestor chain from head backwards
    chain, cursor = [], head
    while cursor:
        c = gh(token, "GET", "/repos/%s/git/commits/%s" % (args.repo, cursor))
        chain.append(c)
        parents = c.get("parents") or []
        cursor = parents[0]["sha"] if parents else None

    first_bad = 0
    for index, c in enumerate(chain):
        if affected(c["message"]):
            first_bad = index
    if first_bad == 0 and not affected(chain[0]["message"]):
        print("no affected commit messages found; nothing to do")
        return 0
    print("branch head: %s; %d commits inspected; oldest affected = position %d"
          % (head[:8], len(chain), first_bad))

    # rebuild from the last clean ancestor downwards (chain is head -> root)
    remap = {}
    old_tree = chain[0]["tree"]["sha"]
    for c in reversed(chain[: first_bad + 1]):
        sha = c["sha"]
        message = c["message"]
        new_message = message
        for prefix, text in overrides.items():
            if sha.startswith(prefix):
                new_message = text.rstrip("\n")
                break
        else:
            if affected(message):
                new_message = clean(message)
        parents = [remap[p["sha"]] for p in (c.get("parents") or [])]
        if new_message == message and all(p == orig["sha"] for p, orig in
                                          zip(parents, c.get("parents") or [])):
            remap[sha] = sha
            continue
        payload = {
            "message": new_message,
            "tree": c["tree"]["sha"],
            "parents": parents,
            "author": c["author"],
            "committer": c["committer"],
        }
        if args.dry_run:
            print("dry-run: would rewrite %s (%d -> %d chars)"
                  % (sha[:8], len(message), len(new_message)))
            remap[sha] = sha
            continue
        made = gh(token, "POST", "/repos/%s/git/commits" % args.repo, payload)
        remap[sha] = made["sha"]
        print("rewrote %s -> %s" % (sha[:8], made["sha"][:8]))

    new_head = remap[head]
    if new_head == head:
        print("head unchanged")
        return 0
    new_tree = gh(token, "GET", "/repos/%s/git/commits/%s" % (args.repo, new_head))["tree"]["sha"]
    if new_tree != old_tree:
        sys.exit("ABORT: tree changed (%s -> %s); messages only were intended"
                 % (old_tree[:8], new_tree[:8]))
    print("tree unchanged: %s" % new_tree[:8])

    if not args.dry_run:
        gh(token, "PATCH", "/repos/%s/git/refs/heads/%s" % (args.repo, args.branch),
           {"sha": new_head, "force": True})
        print("refs/heads/%s -> %s" % (args.branch, new_head[:8]))
        if args.tag:
            tag_ref = gh(token, "GET", "/repos/%s/git/ref/tags/%s" % (args.repo, args.tag))
            old_tag_sha = tag_ref["object"]["sha"]
            if tag_ref["object"]["type"] == "tag":
                old_tag = gh(token, "GET", "/repos/%s/git/tags/%s" % (args.repo, old_tag_sha))
                made = gh(token, "POST", "/repos/%s/git/tags" % args.repo, {
                    "tag": args.tag, "message": old_tag["message"], "object": new_head,
                    "type": "commit", "tagger": old_tag["tagger"],
                })
                gh(token, "PATCH", "/repos/%s/git/refs/tags/%s" % (args.repo,
                                                                   urllib.parse.quote(args.tag, safe="")),
                   {"sha": made["sha"], "force": True})
                print("tag %s -> %s" % (args.tag, made["sha"][:8]))
            else:
                gh(token, "PATCH", "/repos/%s/git/refs/tags/%s" % (args.repo,
                                                                   urllib.parse.quote(args.tag, safe="")),
                   {"sha": new_head, "force": True})
                print("lightweight tag %s -> %s" % (args.tag, new_head[:8]))
        # keep the release pointing at the rewritten head
        rel = gh(token, "GET", "/repos/%s/releases/tags/%s" % (args.repo, args.tag or "nope")) \
            if args.tag else {}
        if rel.get("id"):
            gh(token, "PATCH", "/repos/%s/releases/%s" % (args.repo, rel["id"]),
               {"tag_name": args.tag, "target_commitish": new_head})
            print("release %s retargeted" % rel.get("name") or args.tag)
    return 0


if __name__ == "__main__":
    sys.exit(main())
