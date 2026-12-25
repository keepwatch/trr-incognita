#!/usr/bin/env python3
"""
TRR Status — zero-overhead view of confirmed TRRs on `main`, unmerged draft
branches pending human review, and prioritized unstarted backlog items across
products.

Git branches are the review gate:
  - Merged into `main`     => confirmed / human-approved TRR library
  - Unmerged branch        => pending human review (in progress or ready to review)
  - research/backlog.json  => unstarted / prioritized backlog items

Usage:
    python3 tools/trr_status.py
    python3 tools/trr_status.py --fetch
    python3 tools/trr_status.py --fetch --write-md
    python3 tools/trr_status.py --check-md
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
DEFAULT_README_PATH = os.path.join(REPO, "research", "README.md")
PLATFORMS_PATH = os.path.join(REPO, "platforms.json")
BACKLOG_PATH = os.path.join(REPO, "research", "backlog.json")
TRR_PATH_RE = re.compile(r"^research/(trr[0-9a-f]{6})/([a-z0-9]+)/", re.IGNORECASE)
PR_NUM_RE = re.compile(r"/pull/(\d+)")
PRIORITY_RANK = {
    "high": 0,
    "medium": 1,
    "low": 2,
    "tbd": 3,
}
PRIORITY_CANONICAL = {
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "tbd": "TBD",
}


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


def merge_base(ref_a, ref_b):
    res = run_git(["merge-base", ref_a, ref_b])
    return res.stdout.strip() if res.returncode == 0 else ""


def is_ancestor(ancestor, descendant):
    return run_git(["merge-base", "--is-ancestor", ancestor, descendant]).returncode == 0


def file_exists_at(ref, path):
    return run_git(["cat-file", "-e", f"{ref}:{path}"]).returncode == 0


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


def load_json_file(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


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


def inspect_pending_branch(base_ref, base_trrs_by_key, branch, include_stale=False):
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

    # Compare against the merge-base by default so older branches don't falsely
    # report TRRs that only changed later on `main`.
    if include_stale:
        compare_trrs_by_key = base_trrs_by_key
    else:
        mb = merge_base(base_ref, ref)
        if mb:
            mb_trrs = read_index_at(mb)
            compare_trrs_by_key = {
                (e.get("id", "").upper(), e.get("platform", "").lower()): e for e in mb_trrs
            }
        else:
            compare_trrs_by_key = base_trrs_by_key

    touched_keys = set()
    for path in changed_files:
        m = TRR_PATH_RE.match(path)
        if m:
            touched_keys.add((m.group(1).upper(), m.group(2).lower()))

    for key, entry in branch_by_key.items():
        compare_entry = compare_trrs_by_key.get(key)
        if compare_entry is None or compare_entry != entry:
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
                "priority": entry.get("priority") if entry else None,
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


def normalize_priority(value):
    if not value:
        return "TBD"
    key = str(value).strip().lower()
    return PRIORITY_CANONICAL.get(key, "TBD")


def resolve_priority(overrides, trr_id, platform, external_ids, own_priority=None):
    if not isinstance(overrides, dict):
        overrides = {}
    upper_overrides = {str(k).upper(): v for k, v in overrides.items()}
    if trr_id and trr_id.upper() in upper_overrides:
        return normalize_priority(upper_overrides[trr_id.upper()])
    for ext in external_ids or []:
        key = f"{platform}:{ext}".upper()
        if key in upper_overrides:
            return normalize_priority(upper_overrides[key])
    return normalize_priority(own_priority)


def attack_sort_key(external_ids):
    if not external_ids:
        return (1, ())
    first = str(external_ids[0]).upper()
    parts = re.split(r"([0-9]+)", first)
    return (0, tuple(int(p) if p.isdigit() else p for p in parts if p))


def format_upstream_md(c):
    status = c.get("upstream_status") or "not_submitted"
    pr_url = c.get("upstream_pr_url")
    assigned_id = c.get("upstream_assigned_id")
    if pr_url:
        m = PR_NUM_RE.search(pr_url)
        label = f"PR #{m.group(1)}" if m else "PR"
        text = f"[{label}]({pr_url}) (`{status}`)"
    else:
        text = f"`{status}`"
    if assigned_id:
        text = f"{text} — `{assigned_id}`"
    return text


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


def build_platform_rows(base_ref, confirmed, pending, backlog_doc):
    overrides = backlog_doc.get("priority_overrides") or {}
    backlog_items = backlog_doc.get("backlog") or []
    always_show = [str(p).lower() for p in (backlog_doc.get("always_show_platforms") or [])]

    by_platform = {}
    rows_by_trr = {}
    covered_ext_ids = set()

    for c in confirmed:
        plat = (c.get("platform") or "").lower()
        tid = (c.get("id") or "").upper()
        ext_ids = c.get("external_ids") or []
        for ext in ext_ids:
            covered_ext_ids.add((plat, str(ext).upper()))

        priority = resolve_priority(overrides, tid, plat, ext_ids, c.get("priority"))
        readme_rel = f"{tid.lower()}/{plat}/README.md"
        readme_repo = f"research/{readme_rel}"
        title = c.get("title") or "-"
        if file_exists_at(base_ref, readme_repo) or os.path.exists(os.path.join(REPO, readme_repo)):
            technique_cell = f"[{title}]({readme_rel})"
        else:
            technique_cell = title

        row = {
            "priority": priority,
            "id": f"`{c['id']}`",
            "external_ids": ext_ids,
            "attack": ", ".join(f"`{e}`" for e in ext_ids) if ext_ids else "-",
            "technique": technique_cell,
            "stage": f"`{c.get('status') or '-'}`",
            "review": "`main`",
            "upstream": format_upstream_md(c),
            "_id_sort": c.get("id", ""),
            "_pending_updates": [],
        }
        by_platform.setdefault(plat, []).append(row)
        rows_by_trr[(plat, tid)] = row

    for b in pending:
        for item in b["trrs"]:
            plat = (item.get("platform") or "").lower()
            tid = (item.get("id") or "").upper()
            ext_ids = item.get("external_ids") or []
            for ext in ext_ids:
                covered_ext_ids.add((plat, str(ext).upper()))

            existing = rows_by_trr.get((plat, tid))
            if existing is not None:
                if b["branch"] not in existing["_pending_updates"]:
                    existing["_pending_updates"].append(b["branch"])
                continue

            priority = resolve_priority(overrides, tid, plat, ext_ids, item.get("priority"))
            review_label = f"branch `{b['branch']}`"
            if item.get("change") == "updated":
                review_label += " (updated)"

            row = {
                "priority": priority,
                "id": f"`{item['id']}`",
                "external_ids": ext_ids,
                "attack": ", ".join(f"`{e}`" for e in ext_ids) if ext_ids else "-",
                "technique": item.get("title") or "-",
                "stage": f"`{item.get('status') or '-'}`",
                "review": review_label,
                "upstream": "-",
                "_id_sort": item.get("id", ""),
                "_pending_updates": [],
            }
            by_platform.setdefault(plat, []).append(row)
            rows_by_trr[(plat, tid)] = row

    for row in rows_by_trr.values():
        if row["_pending_updates"]:
            branches = ", ".join(f"`{name}`" for name in row["_pending_updates"])
            if row["review"] == "`main`":
                row["review"] = f"`main` (pending update: {branches})"
            else:
                row["review"] = f"{row['review']} (also: {branches})"

    for item in backlog_items:
        plat = (item.get("platform") or "").lower()
        if not plat:
            continue
        ext_ids = item.get("external_ids") or []
        if ext_ids and all((plat, str(e).upper()) in covered_ext_ids for e in ext_ids):
            continue
        priority = normalize_priority(item.get("priority"))
        by_platform.setdefault(plat, []).append(
            {
                "priority": priority,
                "id": "-",
                "external_ids": ext_ids,
                "attack": ", ".join(f"`{e}`" for e in ext_ids) if ext_ids else "-",
                "technique": item.get("title") or "-",
                "stage": "`unstarted`",
                "review": "backlog",
                "upstream": "-",
                "_id_sort": item.get("title") or "",
            }
        )

    for plat in list(by_platform.keys()):
        by_platform[plat].sort(
            key=lambda r: (
                PRIORITY_RANK.get(r["priority"].lower(), 99),
                attack_sort_key(r["external_ids"]),
                r["_id_sort"],
            )
        )

    ordered_platforms = []
    for plat in always_show:
        if plat not in ordered_platforms:
            ordered_platforms.append(plat)
            by_platform.setdefault(plat, [])
    for plat in sorted(by_platform.keys()):
        if plat not in ordered_platforms:
            ordered_platforms.append(plat)

    return ordered_platforms, by_platform


def render_markdown(base_ref, confirmed, pending, platforms_doc, backlog_doc):
    platforms_meta = platforms_doc.get("platforms") or {}
    ordered_platforms, by_platform = build_platform_rows(base_ref, confirmed, pending, backlog_doc)

    lines = [
        "# Research Index & TRR Tracker",
        "",
        "Central tracker of Technique Research Reports (TRRs) across confirmed (`main`), pending review (draft branches), and prioritized unstarted backlog items (`research/backlog.json`).",
        "",
        "Local IDs use collision-free 6-character hex short GUIDs (`TRR<6HEX>`, generated via `python3 tools/trr_lint.py --new-id`) and are remapped automatically to `TRR0000` when cutting an isolated snapshot for `tired-labs/techniques` via `python3 tools/stage_upstream.py TRR<6HEX>`.",
        "",
        "- **Branch = pending human review**, **`main` = confirmed / approved**.",
        "- **New contributor?** Start with [`docs/GETTING_STARTED.md`](../docs/GETTING_STARTED.md).",
        "- **Regenerate this file**: `python3 tools/trr_status.py --fetch --write-md`",
        "- **Workflow & docs TODOs**: see [`docs/TODO.md`](../docs/TODO.md).",
        "",
        "## Lifecycle Statuses",
        "",
        "- **`unstarted`**: Prioritized or tracked in [`backlog.json`](backlog.json); no research branch created yet (open to pick up).",
        "- **`hypothesized`**: Stage 1 complete — background research, MECE candidate procedures (`P1..Pn`), theorized telemetry, and Atomic Red Team validation tests are ready for lab execution.",
        "- **`tested`**: Empirical telemetry captured in local `telemetry/` and reconciled in `worklog/telemetry-analysis.md`.",
        "- **`assembled`**: Overlapping candidates consolidated into canonical procedures (`A`, `B`, ...), Arrows.app DDMs rendered, and `README.md` passing `tools/trr_lint.py`.",
        "- **`staged`**: Isolated `tired-labs/techniques` snapshot generated via `tools/stage_upstream.py`.",
        "",
    ]

    for plat in ordered_platforms:
        meta = platforms_meta.get(plat) or {}
        name = meta.get("name") or plat.upper()
        lines.append(f"## {name} (`{plat}`)")
        lines.append("")
        lines.append("| Priority | ID | ATT&CK | Technique | Stage | Review Status | Upstream |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        rows = by_platform.get(plat) or []
        if rows:
            for r in rows:
                lines.append(
                    f"| {r['priority']} | {r['id']} | {r['attack']} | {r['technique']} | {r['stage']} | {r['review']} | {r['upstream']} |"
                )
        else:
            lines.append("| - | - | - | _No TRRs or backlog items yet._ | - | - | - |")
        lines.append("")

    lines.extend(
        [
            "## Adding a New Product / DPM",
            "",
            "1. Add the product's short platform code and display name to [`platforms.json`](../platforms.json) (set `upstream_registered: false` if not yet in `tired-labs/techniques`).",
            "2. Add unstarted items to [`backlog.json`](backlog.json) using that platform code (optionally add the code to `always_show_platforms` to render an empty table before items exist).",
            "3. Run `python3 tools/trr_status.py --fetch --write-md` to regenerate this page.",
            "",
        ]
    )

    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(
        description="Show confirmed TRRs on main (with upstream status), unmerged branches pending review, and backlog items."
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
        "--include-stale",
        action="store_true",
        help="Compare branch index.json directly against base instead of merge-base",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON",
    )
    ap.add_argument(
        "--write-md",
        nargs="?",
        const=DEFAULT_README_PATH,
        default=None,
        metavar="PATH",
        help="Write generated tracker markdown (default: research/README.md)",
    )
    ap.add_argument(
        "--check-md",
        nargs="?",
        const=DEFAULT_README_PATH,
        default=None,
        metavar="PATH",
        help="Check that tracker markdown matches generated output (default: research/README.md)",
    )
    args = ap.parse_args()

    if args.fetch:
        res = run_git(["fetch", "origin", "--prune", "+refs/heads/*:refs/remotes/origin/*"])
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
                "priority": e.get("priority"),
                "upstream_status": up.get("status", "not_submitted"),
                "upstream_assigned_id": up.get("assigned_id"),
                "upstream_pr_url": up.get("pr_url"),
            }
        )

    pending = []
    for branch in list_candidate_branches():
        info = inspect_pending_branch(
            base_ref,
            base_trrs_by_key,
            branch,
            include_stale=args.include_stale,
        )
        if info:
            pending.append(info)

    platforms_doc = load_json_file(PLATFORMS_PATH, {"platforms": {}})
    backlog_doc = load_json_file(
        BACKLOG_PATH,
        {"always_show_platforms": [], "priority_overrides": {}, "backlog": []},
    )

    if args.write_md:
        md = render_markdown(base_ref, confirmed, pending, platforms_doc, backlog_doc)
        target = os.path.abspath(args.write_md)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(md)
        print(f"Wrote {os.path.relpath(target, REPO)}")
        if not args.json and not args.check_md:
            return 0

    if args.check_md:
        md = render_markdown(base_ref, confirmed, pending, platforms_doc, backlog_doc)
        target = os.path.abspath(args.check_md)
        rel = os.path.relpath(target, REPO)
        if not os.path.exists(target):
            sys.exit(
                f"trr_status: {rel} is missing. Run: python3 tools/trr_status.py --fetch --write-md"
            )
        with open(target, "r", encoding="utf-8") as fh:
            existing = fh.read()
        if existing != md:
            sys.exit(
                f"trr_status: {rel} is out of date. Run: python3 tools/trr_status.py --fetch --write-md"
            )
        print(f"{rel} is up to date.")
        return 0

    payload = {
        "base_ref": base_ref,
        "base_commit": base_commit,
        "confirmed": confirmed,
        "pending_review": pending,
        "backlog": backlog_doc.get("backlog") or [],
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

    backlog_items = backlog_doc.get("backlog") or []
    print(f"\nBacklog Items ({len(backlog_items)} in research/backlog.json):")
    if backlog_items:
        rows = []
        for item in sorted(
            backlog_items,
            key=lambda i: (
                i.get("platform", ""),
                PRIORITY_RANK.get(normalize_priority(i.get("priority")).lower(), 99),
                attack_sort_key(i.get("external_ids") or []),
            ),
        ):
            ext = ",".join(item.get("external_ids") or []) or "-"
            rows.append(
                [
                    normalize_priority(item.get("priority")),
                    item.get("platform", "-"),
                    ext,
                    "unstarted",
                    item.get("title", "-"),
                ]
            )
        print(format_table(["Priority", "Plat", "ATT&CK", "Stage", "Title"], rows))
    else:
        print("  (none)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
