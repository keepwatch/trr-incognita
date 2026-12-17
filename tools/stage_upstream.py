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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from render_ddm import find_chrome, render as render_ddm  # noqa: E402
from setup_contributor import (  # noqa: E402
    get_contributor_display,
    is_placeholder as is_placeholder_contributor,
)


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def remap_trr_text(text, trr_id):
    text = text.replace(trr_id.upper(), "TRR0000")
    text = text.replace(trr_id.lower(), "trr0000")
    return text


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


def rewrite_local_art_links(text):
    """Rewrite local relative atomics/ ref definitions to upstream GitHub URLs."""
    return re.sub(
        r"^(\[[^\]]+\]:\s*)(?:\.\./)+atomics/(T\d{4}(?:\.\d{3})?/\S+)$",
        r"\1https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/\2",
        text,
        flags=re.MULTILINE,
    )


def stage_trr(entry, platforms, contributor=None):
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
    readme_remapped = remap_trr_text(readme_text, trr_id)
    readme_remapped, _ = apply_contributor_if_placeholder(readme_remapped, contributor=contributor)
    readme_remapped = rewrite_local_art_links(readme_remapped)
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
        "--contributor",
        help="Override contributor attribution when replacing placeholder Contributors metadata",
    )
    ap.add_argument(
        "--keep-guids",
        action="store_true",
        help="Preserve auto_generated_guid entries in staged ART YAML",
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
            stage_trr(entry, platforms, contributor=args.contributor)
        stage_atomics(entry, keep_guids=args.keep_guids)

    print("\nDone. Review files under upstream/ and follow UPSTREAM.md to submit PRs.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
