#!/usr/bin/env python3
"""
Upstream Stager — exports clean PR-ready bundles for tired-labs/techniques and
redcanaryco/atomic-red-team from a local TRR staging folder.

Usage:
    python3 tools/stage_upstream.py TRR<6HEX>
    python3 tools/stage_upstream.py TRR<6HEX> --art-only
    python3 tools/stage_upstream.py TRR<6HEX> --keep-guids
"""

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESEARCH = os.path.join(REPO, "research")
ATOMICS = os.path.join(REPO, "atomics")
UPSTREAM = os.path.join(REPO, "upstream")

DEFAULT_REPO_URL = "https://github.com/keepwatch/trr-incognita"
DEFAULT_REPO_BRANCH = "main"
REF_DEF_RE = re.compile(r"^(\s*\[[^\]]+\]:\s*)(\S+)(.*)$")
FENCE_RE = re.compile(r"^\s*```")
EXTERNAL_URL_RE = re.compile(r"^(?:https?|ftp)://|^mailto:", re.IGNORECASE)
INLINE_PARENT_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(\s*\.\./[^)]+\)")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from render_ddm import find_chrome, render as render_ddm  # noqa: E402


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def remap_trr_text(text, trr_id):
    text = text.replace(trr_id.upper(), "TRR0000")
    text = text.replace(trr_id.lower(), "trr0000")
    return text


def rewrite_repo_links(
    text,
    src_dir,
    trr_id,
    repo_url=DEFAULT_REPO_URL,
    repo_branch=DEFAULT_REPO_BRANCH,
):
    """Rewrite local repo-relative reference links to trr-incognita URLs."""
    out_lines = []
    rewritten = 0
    in_fence = False
    base_url = repo_url.rstrip("/")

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

            if os.path.commonpath([REPO, abs_target]) == REPO:
                rel_to_repo = os.path.relpath(abs_target, REPO).replace("\\", "/")
                kind = "tree" if os.path.isdir(abs_target) else "blob"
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


def stage_trr(entry, platforms, repo_url=DEFAULT_REPO_URL, repo_branch=DEFAULT_REPO_BRANCH):
    trr_id = entry["id"].upper()
    plat = entry["platform"].lower()
    src_dir = os.path.join(RESEARCH, trr_id.lower(), plat)
    readme_src = os.path.join(src_dir, "README.md")

    if not os.path.exists(readme_src):
        print(f"[SKIP] TRR staging skipped: {os.path.relpath(readme_src, REPO)} does not exist yet (Stage 1).")
        return None

    dst_dir = os.path.join(UPSTREAM, "tired-labs", "reports", "trr0000", plat)
    if os.path.exists(dst_dir):
        shutil.rmtree(dst_dir)
    os.makedirs(dst_dir, exist_ok=True)

    # Copy & remap README.md
    with open(readme_src, encoding="utf-8") as fh:
        readme_text = fh.read()
    readme_remapped, rewritten_links = rewrite_repo_links(
        readme_text,
        src_dir,
        trr_id,
        repo_url=repo_url,
        repo_branch=repo_branch,
    )
    if rewritten_links:
        print(f"[OK]   Rewrote {rewritten_links} local repo link(s) to {repo_url.rstrip('/')} ({repo_branch}).")
    # Remove any local-only Status row if present
    readme_remapped = re.sub(r"^\|\s*Status\s*\|.*\|\r?\n", "", readme_remapped, flags=re.MULTILINE)
    dst_readme = os.path.join(dst_dir, "README.md")
    with open(dst_readme, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(readme_remapped)

    # Copy & remap ddms/
    src_ddms = os.path.join(src_dir, "ddms")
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
    src_imgs = os.path.join(src_dir, "images")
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

    # Lint staged TRR
    lint_cmd = [sys.executable, os.path.join(REPO, "tools", "trr_lint.py"), dst_readme, "--no-index"]
    if not chrome:
        lint_cmd.append("--skip-ddm-hash")
    res = subprocess.run(lint_cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[WARN] Staged TRR lint reported issues:\n{res.stdout}{res.stderr}")
    else:
        print(f"[OK]   Staged TRR lint passed: {os.path.relpath(dst_dir, REPO)}")

    return dst_dir


def scrub_art_yaml(text, trr_id, keep_guids=False):
    out_lines = []
    # Matches local prefixes like "P1 — ", "P7a — ", "TRR4F8A2C.SNOW.A — ", "TRR9001.SNOW.A — "
    prefix_re = re.compile(
        r'^(\s*-\s*name:\s*["\']?)(?:TRR(?:\d{4}|[0-9A-F]{6})\.[A-Z0-9]{2,6}\.[A-Z]|P\d+[a-z]?)\s*[—-]\s*'
    )
    guid_re = re.compile(r"^\s*auto_generated_guid:\s*.*$")
    staging_comment_re = re.compile(r"^\s*#\s*Staging reference:.*$", re.IGNORECASE)

    for line in text.splitlines():
        if staging_comment_re.match(line):
            continue
        if not keep_guids and guid_re.match(line):
            continue
        line = prefix_re.sub(r"\1", line)
        line = line.replace(trr_id.upper(), "TRR0000").replace(trr_id.lower(), "trr0000")
        out_lines.append(line)

    return "\n".join(out_lines) + "\n"


def stage_atomics(entry, keep_guids=False):
    trr_id = entry["id"].upper()
    ext_ids = entry.get("external_ids") or []
    staged = []

    for tid in ext_ids:
        src_dir = os.path.join(ATOMICS, tid)
        src_yaml = os.path.join(src_dir, f"{tid}.yaml")
        if not os.path.exists(src_yaml):
            print(f"[WARN] Atomic YAML not found for {tid}: {os.path.relpath(src_yaml, REPO)}")
            continue

        dst_dir = os.path.join(UPSTREAM, "atomic-red-team", "atomics", tid)
        if os.path.exists(dst_dir):
            shutil.rmtree(dst_dir)
        os.makedirs(dst_dir, exist_ok=True)

        with open(src_yaml, encoding="utf-8") as fh:
            raw = fh.read()
        cleaned = scrub_art_yaml(raw, trr_id, keep_guids=keep_guids)
        dst_yaml = os.path.join(dst_dir, f"{tid}.yaml")
        with open(dst_yaml, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(cleaned)

        src_scripts = os.path.join(src_dir, "src")
        if os.path.isdir(src_scripts):
            shutil.copytree(src_scripts, os.path.join(dst_dir, "src"))

        res = subprocess.run(
            [sys.executable, os.path.join(REPO, "tools", "art_lint.py"), dst_yaml],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            print(f"[WARN] Staged ART lint reported issues for {tid}:\n{res.stdout}{res.stderr}")
        else:
            print(f"[OK]   Staged ART bundle passed lint: {os.path.relpath(dst_dir, REPO)}")

        staged.append(dst_dir)

    return staged


def main():
    ap = argparse.ArgumentParser(description="Stage upstream PR bundles for a TRR.")
    ap.add_argument("trr_id", help="Local TRR short-GUID ID (e.g., TRR4F8A2C)")
    ap.add_argument("--art-only", action="store_true", help="Stage only Atomic Red Team tests")
    ap.add_argument(
        "--keep-guids",
        action="store_true",
        help="Preserve auto_generated_guid entries in staged ART YAML",
    )
    ap.add_argument(
        "--repo-url",
        default=DEFAULT_REPO_URL,
        help=f"Source repo URL for rewritten local links (default: {DEFAULT_REPO_URL})",
    )
    ap.add_argument(
        "--repo-branch",
        default=DEFAULT_REPO_BRANCH,
        help=f"Source repo branch for rewritten local links (default: {DEFAULT_REPO_BRANCH})",
    )
    args = ap.parse_args()

    idx = load_json(os.path.join(RESEARCH, "index.json"))
    platforms = load_json(os.path.join(REPO, "platforms.json")).get("platforms", {})
    trr_id = args.trr_id.upper()
    matches = [e for e in idx.get("trrs", []) if e.get("id", "").upper() == trr_id]
    if not matches:
        sys.exit(f"stage_upstream: TRR '{trr_id}' not found in research/index.json")

    for entry in matches:
        print(f"=== Staging {entry['id']} ({entry['platform']}) ===")
        if not args.art_only:
            stage_trr(entry, platforms, repo_url=args.repo_url, repo_branch=args.repo_branch)
        stage_atomics(entry, keep_guids=args.keep_guids)

    print("\nDone. Review files under upstream/ and follow UPSTREAM.md to submit PRs.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
