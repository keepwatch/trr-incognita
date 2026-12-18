#!/usr/bin/env python3
"""
TRR Status — zero-overhead view of confirmed TRRs on `main` vs. branches pending
human review, plus upstream `tired-labs/techniques` publication status.

Git branches are the review gate:
  - Merged into `main`     => confirmed / human-approved TRR library
  - Unmerged branch        => pending human review (in progress or ready to review)

Usage:
    python3 tools/trr_status.py
    python3 tools/trr_status.py --fetch
    python3 tools/trr_status.py --base origin/main
    python3 tools/trr_status.py --json
"""

import argparse
import json
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRR_PATH_RE = re.compile(r"^research/(trr[0-9a-f]{6})/([a-z0-9]+)/", re.IGNORECASE)


def run_git(args, check=False):
    return subprocess.run(
        ["git", *args],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=check,
    )


def ref_exists(ref):
    return run_git(["rev-parse", "--verify", f"{ref}^{{commit}}"]).returncode == 0


def commit_sha(ref):
    res = run_git(["rev-parse", "--verify", f"{ref}^{{commit}}"])
    return res.stdout.strip() if res.returncode == 0 else ""


def is_ancestor(ancestor, descendant):
    return run_git(["merge-base", "--is-ancestor", ancestor, descendant]).returncode == 0


def choose_default_base():
    """Prefer origin/main if it is ahead of local main; otherwise use main."""
    has_main = ref_exists("main")
    has_origin_main = ref_exists("origin/main")
    if has_main and has_origin_main:
        if commit_sha("main") != commit_sha("origin/main") and is_ancestor("main", "origin/main"):
            return "origin/main"
        return "main"
    if has_main:
        return "main"
    if has_origin_main:
        return "origin/main"
    return "HEAD"


def read_index_at(ref):
    res = run_git(["show", f"{ref}:research/index.json"])
    if res.returncode != 0:
        return []
    try:
        doc = json.loads(res.stdout)
        return doc.get("trrs", []) if isinstance(doc, dict) else []
    except ValueError:
        return []


def list_candidate_branches():
    """Collect non-main local and origin branches, preferring the newer ref per name."""
    res = run_git(
        [
            "for-each-ref",
            "--format=%(refname)\t%(refname:short)\t%(objectname)\t%(committerdate:short)\t%(committerdate:unix)",
            "refs/heads",
            "refs/remotes/origin",
        ]
    )
    if res.returncode != 0:
        return []

    by_name = {}
    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        full_ref, short_ref, sha, date_str, unix_ts = line.split("\t")
        if full_ref == "refs/remotes/origin/HEAD" or short_ref in ("main", "origin/main", "origin/HEAD"):
            continue
        is_remote = full_ref.startswith("refs/remotes/origin/")
        logical_name = short_ref[len("origin/"):] if is_remote else short_ref
        ts = int(unix_ts or "0")

        existing = by_name.get(logical_name)
        if existing is None or ts > existing["ts"] or (ts == existing["ts"] and not is_remote):
            by_name[logical_name] = {
                "name": logical_name,
                "ref": short_ref,
                "sha": sha,
                "date": date_str,
                "ts": ts,
            }

    return sorted(by_name.values(), key=lambda b: (-b["ts"], b["name"]))


def inspect_pending_branch(base_ref, base_trrs_by_key, branch):
    ref = branch["ref"]
    if is_ancestor(ref, base_ref):
        return None

    diff_res = run_git(["diff", "--name-only", f"{base_ref}...{ref}", "--", "research/"])
    if diff_res.returncode != 0:
        return None
    changed_files = [f for f in diff_res.stdout.splitlines() if f.strip()]
    if not changed_files:
        return None

    ahead_res = run_git(["rev-list", "--count", f"{base_ref}..{ref}"])
    commits_ahead = int(ahead_res.stdout.strip() or "0") if ahead_res.returncode == 0 else 0

    branch_trrs = read_index_at(ref)
    branch_by_key = {(e.get("id", "").upper(), e.get("platform", "").lower()): e for e in branch_trrs}

    touched_keys = set()
    for path in changed_files:
        m = TRR_PATH_RE.match(path)
        if m:
            touched_keys.add((m.group(1).upper(), m.group(2).lower()))

    for key, entry in branch_by_key.items():
        base_entry = base_trrs_by_key.get(key)
        if base_entry is None or base_entry != entry:
            touched_keys.add(key)

    items = []
    for tid, plat in sorted(touched_keys):
        entry = branch_by_key.get((tid, plat))
        is_new = (tid, plat) not in base_trrs_by_key
        items.append(
            {
                "id": tid,
                "platform": plat,
                "change": "new" if is_new else "updated",
                "title": entry.get("title", "") if entry else "(not yet in index.json)",
                "external_ids": (entry.get("external_ids") or []) if entry else [],
                "status": entry.get("status", "unindexed") if entry else "unindexed",
            }
        )

    if not items:
        return None

    return {
        "branch": branch["name"],
        "ref": ref,
        "commit": branch["sha"][:10],
        "updated": branch["date"],
        "commits_ahead": commits_ahead,
        "trrs": items,
    }


def format_table(headers, rows):
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    sep = "  "
    lines = [
        sep.join(h.ljust(widths[i]) for i, h in enumerate(headers)),
        sep.join("-" * widths[i] for i in range(len(headers))),
    ]
    for row in rows:
        lines.append(sep.join(cell.ljust(widths[i]) for i, cell in enumerate(row)))
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(
        description="Show confirmed TRRs on main (with upstream status) and unmerged branches pending review."
    )
    ap.add_argument(
        "--base",
        default=None,
        help="Git ref representing confirmed/approved TRRs (default: main or origin/main)",
    )
    ap.add_argument(
        "--fetch",
        action="store_true",
        help="Fetch all remote branches from origin before checking status",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON",
    )
    args = ap.parse_args()

    if args.fetch:
        res = run_git(["fetch", "origin", "--prune"])
        if res.returncode != 0:
            sys.exit(f"trr_status: git fetch failed: {res.stderr.strip()}")

    base_ref = args.base or choose_default_base()
    base_commit = commit_sha(base_ref)
    if not base_commit:
        sys.exit(f"trr_status: base ref '{base_ref}' not found")

    confirmed_entries = read_index_at(base_ref)
    base_trrs_by_key = {
        (e.get("id", "").upper(), e.get("platform", "").lower()): e for e in confirmed_entries
    }

    confirmed = []
    for e in confirmed_entries:
        up = e.get("upstream") or {}
        confirmed.append(
            {
                "id": e.get("id", ""),
                "platform": e.get("platform", ""),
                "external_ids": e.get("external_ids") or [],
                "title": e.get("title", ""),
                "status": e.get("status", ""),
                "upstream_status": up.get("status", "not_submitted"),
                "upstream_assigned_id": up.get("assigned_id"),
                "upstream_pr_url": up.get("pr_url"),
            }
        )

    pending = []
    for branch in list_candidate_branches():
        info = inspect_pending_branch(base_ref, base_trrs_by_key, branch)
        if info:
            pending.append(info)

    payload = {
        "base_ref": base_ref,
        "base_commit": base_commit,
        "confirmed": confirmed,
        "pending_review": pending,
    }

    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    print(f"Confirmed / Approved TRRs ({base_ref} @ {base_commit[:10]}):")
    if confirmed:
        rows = []
        for c in confirmed:
            ext = ",".join(c["external_ids"]) or "-"
            up_label = c["upstream_status"]
            if c["upstream_assigned_id"]:
                up_label = f"{up_label} ({c['upstream_assigned_id']})"
            pr = c["upstream_pr_url"] or "-"
            rows.append([c["id"], c["platform"], ext, c["status"], up_label, c["title"], pr])
        print(
            format_table(
                ["ID", "Plat", "ATT&CK", "Stage", "Upstream", "Title", "Upstream PR"],
                rows,
            )
        )
    else:
        print("  (none)")

    print("\nPending Human Review (unmerged branches touching research/):")
    if pending:
        rows = []
        for b in pending:
            for item in b["trrs"]:
                ext = ",".join(item["external_ids"]) or "-"
                rows.append(
                    [
                        b["branch"],
                        f"{item['id']} ({item['change']})",
                        item["platform"],
                        ext,
                        item["status"],
                        b["updated"],
                        item["title"],
                    ]
                )
        print(
            format_table(
                ["Branch", "TRR", "Plat", "ATT&CK", "Stage", "Updated", "Title"],
                rows,
            )
        )
    else:
        print("  (none)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
