#!/usr/bin/env python3
"""
Upstream Stager — exports an isolated, PR-ready tired-labs/techniques snapshot
for a single confirmed TRR.

By default, snapshots are extracted directly from the `main` branch (via
`git archive`) into a per-TRR namespace under `upstream/<trr_id>/` so staging
one TRR never pulls in uncommitted work, unmerged branches, or other TRRs.
Atomic Red Team tests remain in this repository's ART-compatible `atomics/`
directory, and local relative `atomics/` links in staged TRRs are rewritten to
point to this repository's `main` branch.

Usage:
    # Stage TRR013EE1 from committed `main` (default)
    python3 tools/stage_upstream.py TRR013EE1

    # Stage from a specific git ref (e.g., origin/main or a commit SHA)
    python3 tools/stage_upstream.py TRR013EE1 --ref origin/main

    # Preview staging from the current working tree (e.g., before merging to main)
    python3 tools/stage_upstream.py TRR013EE1 --working-tree
"""

import argparse
from datetime import datetime, timezone
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESEARCH = os.path.join(REPO, "research")
UPSTREAM = os.path.join(REPO, "upstream")
DEFAULT_REPO_URL = "https://github.com/keepwatch/trr-incognita"
DEFAULT_REPO_BRANCH = "main"
REF_DEF_RE = re.compile(r"^(\s*\[[^\]]+\]:\s*)(\S+)(.*)$")
FENCE_RE = re.compile(r"^\s*```")
EXTERNAL_URL_RE = re.compile(r"^(?:https?|ftp)://|^mailto:", re.IGNORECASE)
INLINE_PARENT_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(\s*\.\./[^)]+\)")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from render_ddm import find_chrome, render as render_ddm  # noqa: E402
from setup_contributor import (  # noqa: E402
    get_contributor_display,
    is_placeholder as is_placeholder_contributor,
)


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def run_git(args, check=True, text=True):
    return subprocess.run(
        ["git", *args],
        cwd=REPO,
        capture_output=True,
        text=text,
        check=check,
    )


def resolve_git_commit(ref):
    res = run_git(["rev-parse", "--verify", f"{ref}^{{commit}}"], check=False)
    if res.returncode != 0:
        sys.exit(f"stage_upstream: git ref '{ref}' not found: {res.stderr.strip()}")
    return res.stdout.strip()


def read_git_json(ref, rel_path):
    res = run_git(["show", f"{ref}:{rel_path}"], check=False)
    if res.returncode != 0:
        sys.exit(
            f"stage_upstream: unable to read '{rel_path}' from ref '{ref}': {res.stderr.strip()}"
        )
    return json.loads(res.stdout)


def detect_repo_url():
    """Normalize git origin remote URL to https://github.com/<owner>/<repo>."""
    res = run_git(["remote", "get-url", "origin"], check=False)
    if res.returncode != 0:
        return DEFAULT_REPO_URL
    raw = res.stdout.strip()
    m_ssh = re.match(r"^git@([^:]+):(.+?)(?:\.git)?$", raw)
    if m_ssh:
        return f"https://{m_ssh.group(1)}/{m_ssh.group(2)}"
    m_http = re.match(r"^(https?://[^/]+/.+?)(?:\.git)?/?$", raw)
    if m_http:
        return m_http.group(1)
    return DEFAULT_REPO_URL


def extract_trr_from_ref(ref, trr_id, plat, tmp_root):
    """Extract only research/<trr_id>/<plat> from a committed git ref."""
    rel_subpath = f"research/{trr_id.lower()}/{plat}"
    res = run_git(["archive", "--format=tar", ref, "--", rel_subpath], check=False, text=False)
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        sys.exit(
            f"stage_upstream: failed to extract '{rel_subpath}' from ref '{ref}': {err}"
        )
    with tarfile.open(fileobj=io.BytesIO(res.stdout), mode="r:") as tf:
        try:
            tf.extractall(tmp_root, filter="data")
        except TypeError:
            tf.extractall(tmp_root)
    return os.path.join(tmp_root, "research", trr_id.lower(), plat)


def remap_trr_text(text, trr_id):
    text = text.replace(trr_id.upper(), "TRR0000")
    text = text.replace(trr_id.lower(), "trr0000")
    return text


def resolve_link_kind(rel_to_repo, abs_target, source_commit=None):
    """Return 'tree' or 'blob' for a repo-relative link target."""
    if rel_to_repo == ".":
        return "tree"
    if source_commit and source_commit != "working-tree":
        res = run_git(["cat-file", "-t", f"{source_commit}:{rel_to_repo}"], check=False)
        if res.returncode == 0:
            return "tree" if res.stdout.strip() == "tree" else "blob"
        return "blob"
    return "tree" if os.path.isdir(abs_target) else "blob"


def rewrite_repo_links(
    text,
    src_dir,
    trr_id,
    repo_root=REPO,
    source_commit=None,
    repo_url=DEFAULT_REPO_URL,
    repo_branch=DEFAULT_REPO_BRANCH,
):
    """Rewrite local repo-relative reference links to trr-incognita URLs."""
    out_lines = []
    rewritten = 0
    in_fence = False
    base_url = repo_url.rstrip("/")
    norm_root = os.path.normpath(repo_root)

    for lineno, line in enumerate(text.splitlines(), 1):
        if FENCE_RE.match(line):
            in_fence = not in_fence
            out_lines.append(remap_trr_text(line, trr_id))
            continue

        if in_fence:
            out_lines.append(remap_trr_text(line, trr_id))
            continue

        m = REF_DEF_RE.match(line)
        if m:
            prefix, target, suffix = m.groups()
            if not target or target.startswith("#") or EXTERNAL_URL_RE.match(target):
                out_lines.append(remap_trr_text(line, trr_id))
                continue

            if "#" in target:
                raw_path, frag = target.split("#", 1)
                fragment = "#" + frag
            else:
                raw_path, fragment = target, ""

            if not raw_path:
                out_lines.append(remap_trr_text(line, trr_id))
                continue

            abs_target = os.path.normpath(os.path.join(src_dir, raw_path))
            rel_to_src = os.path.relpath(abs_target, src_dir).replace("\\", "/")

            if (
                rel_to_src == "README.md"
                or rel_to_src.startswith("ddms/")
                or rel_to_src.startswith("images/")
            ):
                out_lines.append(remap_trr_text(line, trr_id))
                continue

            if os.path.commonpath([norm_root, abs_target]) == norm_root:
                rel_to_repo = os.path.relpath(abs_target, norm_root).replace("\\", "/")
                kind = resolve_link_kind(rel_to_repo, abs_target, source_commit=source_commit)
                new_target = f"{base_url}/{kind}/{repo_branch}/{rel_to_repo}{fragment}"
                out_lines.append(f"{remap_trr_text(prefix, trr_id)}{new_target}{remap_trr_text(suffix, trr_id)}")
                rewritten += 1
                continue

            out_lines.append(remap_trr_text(line, trr_id))
            continue

        if INLINE_PARENT_LINK_RE.search(line):
            print(f"[WARN] Line {lineno}: inline '../' link found in prose; consider converting to a reference-style link.")
        out_lines.append(remap_trr_text(line, trr_id))

    result = "\n".join(out_lines)
    if text.endswith("\n"):
        result += "\n"
    return result, rewritten


def apply_contributor_if_placeholder(text, contributor=None):
    """Replace placeholder Contributors cell with configured contributor if needed."""
    pattern = re.compile(r"^(\|\s*Contributors\s*\|\s*)([^|\r\n]+?)(\s*\|.*)$", re.MULTILINE)
    m = pattern.search(text)
    if not m:
        return text, None
    current = m.group(2).strip()
    if not is_placeholder_contributor(current):
        return text, current
    resolved = contributor or get_contributor_display()
    if resolved and not is_placeholder_contributor(resolved):
        updated = pattern.sub(rf"\g<1>{resolved}\g<3>", text, count=1)
        return updated, resolved
    print(
        f"[WARN] Metadata Contributors is still a placeholder ('{current}'). "
        f"Run 'python3 tools/setup_contributor.py' or pass --contributor."
    )
    return text, current


def stage_trr(
    entry,
    platforms,
    source_dir,
    source_ref,
    source_commit,
    repo_root=REPO,
    repo_url=DEFAULT_REPO_URL,
    repo_branch=DEFAULT_REPO_BRANCH,
    contributor=None,
):
    trr_id = entry["id"].upper()
    plat = entry["platform"].lower()
    readme_src = os.path.join(source_dir, "README.md")

    if not os.path.exists(readme_src):
        print(
            f"[SKIP] TRR staging skipped: research/{trr_id.lower()}/{plat}/README.md "
            f"does not exist in {source_ref} (Stage 1)."
        )
        return None, True

    bundle_root = os.path.join(UPSTREAM, trr_id.lower())
    dst_dir = os.path.join(bundle_root, "tired-labs", "reports", "trr0000", plat)
    if os.path.exists(dst_dir):
        shutil.rmtree(dst_dir)
    os.makedirs(dst_dir, exist_ok=True)

    # Copy & remap README.md
    with open(readme_src, encoding="utf-8") as fh:
        readme_text = fh.read()
    readme_remapped, rewritten_links = rewrite_repo_links(
        readme_text,
        source_dir,
        trr_id,
        repo_root=repo_root,
        source_commit=source_commit,
        repo_url=repo_url,
        repo_branch=repo_branch,
    )
    readme_remapped, _ = apply_contributor_if_placeholder(readme_remapped, contributor=contributor)
    if rewritten_links:
        print(f"[OK]   Rewrote {rewritten_links} local repo link(s) to {repo_url.rstrip('/')} ({repo_branch}).")
    # Remove any local-only Status row if present
    readme_remapped = re.sub(r"^\|\s*Status\s*\|.*\|\r?\n", "", readme_remapped, flags=re.MULTILINE)
    dst_readme = os.path.join(dst_dir, "README.md")
    with open(dst_readme, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(readme_remapped)

    # Copy & remap ddms/
    src_ddms = os.path.join(source_dir, "ddms")
    remapped_jsons = []
    if os.path.isdir(src_ddms):
        dst_ddms = os.path.join(dst_dir, "ddms")
        os.makedirs(dst_ddms, exist_ok=True)
        for fname in sorted(os.listdir(src_ddms)):
            if fname.startswith("."):
                continue
            src_f = os.path.join(src_ddms, fname)
            dst_name = remap_trr_text(fname, trr_id)
            dst_f = os.path.join(dst_ddms, dst_name)
            if fname.endswith(".json"):
                with open(src_f, encoding="utf-8") as fh:
                    jtxt = fh.read()
                with open(dst_f, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(remap_trr_text(jtxt, trr_id))
                remapped_jsons.append(dst_f)
            elif fname.endswith(".png"):
                shutil.copy2(src_f, dst_f)

    # Copy images/ if present
    src_imgs = os.path.join(source_dir, "images")
    if os.path.isdir(src_imgs):
        dst_imgs = os.path.join(dst_dir, "images")
        shutil.copytree(src_imgs, dst_imgs)

    # Re-render DDM PNGs so stamped hashes match the trr0000 JSONs
    chrome = find_chrome(required=False)
    if remapped_jsons and chrome:
        for jp in remapped_jsons:
            render_ddm(jp, chrome)
        print(f"[OK]   Re-rendered {len(remapped_jsons)} staged DDM PNG(s) with trr0000 hashes.")
    elif remapped_jsons:
        print("[WARN] No headless Chrome/Edge found; skipped re-rendering staged DDM PNGs.")

    # Warn if platform is not registered upstream yet
    pinfo = platforms.get(plat, {})
    if not pinfo.get("upstream_registered", False):
        print(
            f"[NOTE] Platform '{plat}' ({pinfo.get('name', plat)}) is marked upstream_registered=false; "
            f"propose adding it to tired-labs/techniques/platforms.json in your PR."
        )

    # Record snapshot provenance beside the staged bundle
    snapshot_meta = {
        "trr_id": trr_id,
        "platform": plat,
        "title": entry.get("title", ""),
        "source_ref": source_ref,
        "source_commit": source_commit,
        "staged_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "upstream_repo": "tired-labs/techniques",
        "emulation_repo_url": repo_url.rstrip("/"),
        "emulation_ref": repo_branch,
        "staged_path": os.path.relpath(dst_dir, REPO),
    }
    snapshot_path = os.path.join(bundle_root, "snapshot.json")
    with open(snapshot_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(snapshot_meta, fh, indent=2)
        fh.write("\n")

    # Lint staged TRR
    lint_cmd = [sys.executable, os.path.join(REPO, "tools", "trr_lint.py"), dst_readme, "--no-index"]
    if not chrome:
        lint_cmd.append("--skip-ddm-hash")
    res = subprocess.run(lint_cmd, capture_output=True, text=True)
    ok = res.returncode == 0
    if not ok:
        print(f"[FAIL] Staged TRR lint reported issues:\n{res.stdout}{res.stderr}")
    else:
        print(f"[OK]   Staged TRR lint passed: {os.path.relpath(dst_dir, REPO)}")

    return dst_dir, ok


def main():
    ap = argparse.ArgumentParser(
        description="Stage an isolated tired-labs/techniques snapshot for a TRR from a git ref."
    )
    ap.add_argument("trr_id", help="Local TRR short-GUID ID (e.g., TRR013EE1)")
    src_group = ap.add_mutually_exclusive_group()
    src_group.add_argument(
        "--ref",
        default="main",
        help="Git ref to snapshot from (default: main; e.g., origin/main, HEAD, or commit SHA)",
    )
    src_group.add_argument(
        "--working-tree",
        action="store_true",
        help="Stage from the local working directory instead of a committed git ref",
    )
    ap.add_argument(
        "--contributor",
        help="Override contributor attribution when replacing placeholder Contributors metadata",
    )
    ap.add_argument(
        "--repo-url",
        default=None,
        help=f"Base GitHub URL for rewriting local repo links (defaults to origin remote; fallback: {DEFAULT_REPO_URL})",
    )
    ap.add_argument(
        "--repo-branch",
        "--emulation-ref",
        dest="repo_branch",
        default=DEFAULT_REPO_BRANCH,
        help=f"Source repo branch/ref for rewritten local links (default: {DEFAULT_REPO_BRANCH})",
    )
    args = ap.parse_args()

    repo_url = args.repo_url or detect_repo_url()
    trr_id = args.trr_id.upper()

    if args.working_tree:
        source_ref = "working-tree"
        source_commit = "working-tree"
        idx = load_json(os.path.join(RESEARCH, "index.json"))
        platforms = load_json(os.path.join(REPO, "platforms.json")).get("platforms", {})
    else:
        source_ref = args.ref
        source_commit = resolve_git_commit(source_ref)
        idx = read_git_json(source_commit, "research/index.json")
        platforms = read_git_json(source_commit, "platforms.json").get("platforms", {})

    matches = [e for e in idx.get("trrs", []) if e.get("id", "").upper() == trr_id]
    if not matches:
        sys.exit(
            f"stage_upstream: TRR '{trr_id}' not found in research/index.json at {source_ref}"
        )

    all_ok = True
    for entry in matches:
        plat = entry["platform"].lower()
        print(
            f"=== Staging {entry['id']} ({plat}) from {source_ref} "
            f"({source_commit[:10] if source_commit != 'working-tree' else source_commit}) ==="
        )
        if args.working_tree:
            src_dir = os.path.join(RESEARCH, trr_id.lower(), plat)
            _, ok = stage_trr(
                entry=entry,
                platforms=platforms,
                source_dir=src_dir,
                source_ref=source_ref,
                source_commit=source_commit,
                repo_root=REPO,
                repo_url=repo_url,
                repo_branch=args.repo_branch,
                contributor=args.contributor,
            )
            all_ok = all_ok and ok
        else:
            with tempfile.TemporaryDirectory(prefix=f"trr_stage_{trr_id.lower()}_") as tmp_root:
                src_dir = extract_trr_from_ref(source_commit, trr_id, plat, tmp_root)
                _, ok = stage_trr(
                    entry=entry,
                    platforms=platforms,
                    source_dir=src_dir,
                    source_ref=source_ref,
                    source_commit=source_commit,
                    repo_root=tmp_root,
                    repo_url=repo_url,
                    repo_branch=args.repo_branch,
                    contributor=args.contributor,
                )
                all_ok = all_ok and ok

    print(
        f"\nDone. Review files under upstream/{trr_id.lower()}/ and follow UPSTREAM.md "
        f"to submit to tired-labs/techniques."
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
