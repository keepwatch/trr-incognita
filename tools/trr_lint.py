#!/usr/bin/env python3
"""
TRR Linter — deterministic structural & style validation for Technique Research Reports.

Combines TIRED Labs structural checks (from tired-labs/techniques & vasquja/det-eng)
with TRR-STYLE-GUIDE.md formatting rules (from vanvleeta/ai-assist):

  1. Required H2 sections present and in order:
     Metadata, Technique Overview, Technical Background, Procedures,
     Available Emulation Tests, References.
  2. Metadata table carries ID, External IDs, Tactics, Platforms, Contributors,
     and ID matches the folder (trr<6hex> -> TRR<6HEX>, trr0000 -> TRR0000).
  3. Platform folder is registered in platforms.json.
  4. Procedure IDs use TRR(<6HEX>|####).<PLATFORM>.<LETTER> matching folder ID/platform;
     each procedure has a '### ' subsection carrying its ID and a
     'Detection Data Model' subsection embedding ddms/*.png.
  5. Arrows.app DDM JSONs parse (with nodes & relationships), embedded PNGs
     exist, and PNG source hashes match their JSON (unless --skip-ddm-hash).
  6. Style guide checks (TRR-STYLE-GUIDE.md):
     - Prose/list lines wrapped to <=80 chars (exempting tables, code blocks,
       headings, image embeds, link defs, and unbreakable long URLs).
     - Reference-style links only in prose (no inline [text](http...) links
       or bare <http...> autolinks).
     - Unordered lists use '-' rather than '*'.
     - Ordered lists increment sequentially (1., 2., 3.) rather than repeating 1.
     - Asset filenames in ddms/ and images/ are lowercase with underscores.
  7. research/index.json consistency (validates Stage 1/Stage 2 entries too).

Usage:
    python3 tools/trr_lint.py
    python3 tools/trr_lint.py path/to/trr0000/snow/README.md --no-index
"""

import argparse
import glob
import json
import os
import re
import secrets
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESEARCH = os.path.join(REPO, "research")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from render_ddm import check as ddm_png_problem  # noqa: E402
from setup_contributor import is_placeholder as is_placeholder_contributor  # noqa: E402

REQUIRED_SECTIONS = [
    "## Metadata",
    "## Technique Overview",
    "## Technical Background",
    "## Procedures",
    "## Available Emulation Tests",
    "## References",
]
META_ROWS = ["ID", "External IDs", "Tactics", "Platforms", "Contributors"]
VALID_STATUSES = {"hypothesized", "tested", "assembled", "staged"}
VALID_UPSTREAM_STATUSES = {"not_submitted", "draft_pr", "pr_open", "merged"}

DDM_PNG_RE = re.compile(r"!\[[^\]]*\]\(\s*(ddms/[^)\s]+\.png)\s*\)")
TRR_ID_RE = re.compile(r"^TRR(?:\d{4}|[0-9A-F]{6})$")
UPSTREAM_ID_RE = re.compile(r"^TRR(?!0000$)\d{4}$")
PROC_ID_RE = re.compile(r"\bTRR(?:\d{4}|[0-9A-F]{6})\.[A-Z0-9]{2,6}\.[A-Z]\b")
FENCE_RE = re.compile(r"^\s*```")
REF_DEF_RE = re.compile(r"^\s*\[[^\]]+\]:\s*\S+")
INLINE_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(\s*(?:https?://|mailto:)[^)]+\)")
AUTOLINK_RE = re.compile(r"<https?://[^>]+>")
STAR_BULLET_RE = re.compile(r"^\s*\*\s+")
ORDERED_ITEM_RE = re.compile(r"^(\s*)(\d+)\.\s+")
LOWER_ASSET_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9]+$")


def load_platforms():
    path = os.path.join(REPO, "platforms.json")
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    return doc.get("platforms", {})


def section_body(text, heading):
    m = re.search(rf"^{re.escape(heading)}\s*$", text, re.MULTILINE)
    if not m:
        return None
    rest = text[m.end():]
    nxt = re.search(r"\n## ", rest)
    return rest[:nxt.start()] if nxt else rest


def check_style(lines, folder):
    errs = []
    in_fence = False
    ordered_counters = {}

    for lineno, line in enumerate(lines, 1):
        if FENCE_RE.match(line):
            in_fence = not in_fence
            ordered_counters.clear()
            continue
        if in_fence:
            continue

        stripped = line.strip()

        # Reset ordered list tracking on blank lines or non-list content
        m_ord = ORDERED_ITEM_RE.match(line)
        if m_ord:
            indent = len(m_ord.group(1))
            num = int(m_ord.group(2))
            prev = ordered_counters.get(indent, 0)
            if prev > 0 and num == 1:
                errs.append(
                    f"line {lineno}: repeated '1.' in ordered list (use sequential numbering)"
                )
            elif prev > 0 and num != prev + 1:
                errs.append(
                    f"line {lineno}: ordered list jumps from {prev}. to {num}."
                )
            ordered_counters[indent] = num
            # Clear deeper indents
            for k in list(ordered_counters):
                if k > indent:
                    del ordered_counters[k]
        elif stripped == "" or stripped.startswith("#") or stripped.startswith("|"):
            ordered_counters.clear()

        # Unordered list marker check ('-' instead of '*')
        if STAR_BULLET_RE.match(line):
            errs.append(f"line {lineno}: use '-' instead of '*' for unordered lists")

        # Reference-style links only in prose
        if not REF_DEF_RE.match(line):
            if INLINE_LINK_RE.search(line):
                errs.append(
                    f"line {lineno}: inline URL link found; use reference-style links ([text][ref])"
                )
            if AUTOLINK_RE.search(line):
                errs.append(
                    f"line {lineno}: bare <url> autolink found; use reference-style links"
                )

        # 80-character wrapping check (exempting tables, headings, link defs, images, long URLs)
        if len(line) > 80:
            is_table = stripped.startswith("|")
            is_heading = stripped.startswith("#")
            is_ref_def = bool(REF_DEF_RE.match(line))
            is_image = stripped.startswith("![")
            has_long_token = any(len(tok) > 65 for tok in stripped.split())
            if not (is_table or is_heading or is_ref_def or is_image or has_long_token):
                errs.append(
                    f"line {lineno}: length {len(line)} exceeds 80 chars"
                )

    # Asset filename check under ddms/ and images/
    for subdir in ("ddms", "images"):
        sub_path = os.path.join(folder, subdir)
        if not os.path.isdir(sub_path):
            continue
        for fname in sorted(os.listdir(sub_path)):
            if fname.startswith("."):
                continue
            if not LOWER_ASSET_RE.match(fname):
                errs.append(
                    f"{subdir}/{fname}: asset filename must be lowercase with underscores"
                )

    return errs


def lint_report(path, platforms, index=None, skip_ddm_hash=False):
    errs = []
    rel = os.path.relpath(path, REPO)
    folder = os.path.dirname(os.path.abspath(path))
    plat = os.path.basename(folder)
    trr_dir = os.path.basename(os.path.dirname(folder))
    exp_id = trr_dir.upper()
    exp_plat = plat.upper()

    if platforms and plat not in platforms:
        errs.append(f"platform '{plat}' is not registered in platforms.json")

    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    lines = text.splitlines()

    # 1. Required sections present and in order
    positions = {}
    for sec in REQUIRED_SECTIONS:
        m = re.search(rf"^{re.escape(sec)}\s*$", text, re.MULTILINE)
        if not m:
            errs.append(f"missing required section: {sec}")
        else:
            positions[sec] = m.start()
    present = [s for s in REQUIRED_SECTIONS if s in positions]
    if [positions[s] for s in present] != sorted(positions[s] for s in present):
        errs.append("required sections are out of order")

    # 2. Metadata rows + ID match
    meta = section_body(text, "## Metadata") or ""
    for row in META_ROWS:
        if not re.search(rf"\|\s*{re.escape(row)}\s*\|", meta):
            errs.append(f"Metadata table missing row: {row}")
    m = re.search(r"\|\s*ID\s*\|\s*([A-Za-z0-9]+)\s*\|", meta)
    if m and m.group(1) != exp_id:
        errs.append(f"Metadata ID '{m.group(1)}' != folder-derived '{exp_id}'")
    mc = re.search(r"\|\s*Contributors\s*\|\s*([^|\r\n]*?)\s*\|", meta)
    if mc and is_placeholder_contributor(mc.group(1)):
        errs.append(
            f"Metadata Contributors '{mc.group(1).strip()}' is a placeholder; "
            f"run 'python3 tools/setup_contributor.py' and update the Contributors row"
        )

    # 3. Procedure IDs well-formed and consistent with folder
    proc_ids = set(PROC_ID_RE.findall(text))
    if not proc_ids:
        errs.append("no procedure IDs (TRRID.PLATFORM.LETTER) found")
    letters = set()
    for pid in sorted(proc_ids):
        pfx, pl, letter = pid.split(".")
        letters.add(letter)
        if pfx != exp_id:
            errs.append(f"procedure {pid}: prefix != {exp_id}")
        if pl != exp_plat:
            errs.append(f"procedure {pid}: platform != {exp_plat}")

    # 4. Each procedure has a '### ' heading and a DDM subsection embedding ddms/*.png
    chunks = re.split(r"\n(?=### )", text)
    proc_sections = {}
    for chunk in chunks:
        head = chunk.splitlines()[0] if chunk.splitlines() else ""
        if head.startswith("### "):
            for pid in PROC_ID_RE.findall(head):
                proc_sections[pid.split(".")[-1]] = chunk
    for letter in sorted(letters):
        chunk = proc_sections.get(letter)
        if chunk is None:
            errs.append(
                f"procedure {exp_id}.{exp_plat}.{letter}: no '### ' heading carrying its ID"
            )
            continue
        if "Detection Data Model" not in chunk:
            errs.append(f"procedure .{letter}: missing 'Detection Data Model' heading")
        if not DDM_PNG_RE.search(chunk):
            errs.append(f"procedure .{letter}: DDM has no ddms/*.png image embed")

    # 5. DDM JSON validity + PNG hash freshness
    for jp in glob.glob(os.path.join(folder, "ddms", "*.json")):
        try:
            with open(jp, encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data.get("nodes"), list) or not isinstance(
                data.get("relationships"), list
            ):
                errs.append(
                    f"DDM json {os.path.basename(jp)}: missing 'nodes' or 'relationships' list"
                )
        except Exception as exc:  # noqa: BLE001
            errs.append(f"DDM json does not parse: {os.path.basename(jp)}: {exc}")

    for ref in DDM_PNG_RE.findall(text):
        pp = os.path.join(folder, ref)
        jp = os.path.splitext(pp)[0] + ".json"
        if not os.path.exists(pp):
            errs.append(f"embedded DDM png missing: {ref}")
        elif not os.path.exists(jp):
            errs.append(f"DDM png has no JSON source beside it: {ref}")
        elif not skip_ddm_hash:
            try:
                problem = ddm_png_problem(jp)
            except ValueError as exc:
                problem = str(exc)
            if problem:
                errs.append(
                    f"DDM png {ref}: {problem}; run python3 tools/render_ddm.py {os.path.relpath(jp, REPO)}"
                )

    # 6. Style guide rules
    errs.extend(check_style(lines, folder))

    # 7. index.json consistency
    if index is not None:
        entry = next(
            (e for e in index if e.get("id") == exp_id and e.get("platform") == plat),
            None,
        )
        if entry is None:
            errs.append(
                f"research/index.json has no entry with id={exp_id}, platform={plat}"
            )
        else:
            idx_letters = set((entry.get("procedures") or {}).keys())
            if idx_letters != letters:
                errs.append(
                    f"index.json procedures {sorted(idx_letters)} != report procedures {sorted(letters)}"
                )

    return rel, errs


def lint_index(platforms):
    idx_path = os.path.join(RESEARCH, "index.json")
    errs = []
    if not os.path.exists(idx_path):
        return None, ["research/index.json is missing"]
    try:
        with open(idx_path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except Exception as exc:  # noqa: BLE001
        return None, [f"research/index.json does not parse: {exc}"]

    trrs = doc.get("trrs")
    if not isinstance(trrs, list):
        return None, ["research/index.json must contain a 'trrs' list"]

    seen = set()
    for i, entry in enumerate(trrs):
        tid = entry.get("id", "")
        plat = entry.get("platform", "")
        status = entry.get("status", "")
        if not TRR_ID_RE.match(tid):
            errs.append(f"index.json[{i}]: invalid TRR id '{tid}' (expected TRR<6-hex> or TRR####)")
        if platforms and plat not in platforms:
            errs.append(f"index.json[{i}]: platform '{plat}' not in platforms.json")
        if status not in VALID_STATUSES:
            errs.append(
                f"index.json[{i}]: invalid status '{status}' (expected one of {sorted(VALID_STATUSES)})"
            )
        key = (tid, plat)
        if key in seen:
            errs.append(f"index.json[{i}]: duplicate entry {tid}/{plat}")
        seen.add(key)

        folder = os.path.join(RESEARCH, tid.lower(), plat)
        if not os.path.isdir(folder):
            errs.append(f"index.json[{i}]: folder does not exist: {os.path.relpath(folder, REPO)}")
        elif status in ("assembled", "staged") and not os.path.exists(
            os.path.join(folder, "README.md")
        ):
            errs.append(
                f"index.json[{i}]: status is '{status}' but {tid.lower()}/{plat}/README.md is missing"
            )
        elif status == "hypothesized":
            for req in ("worklog/background.md", "worklog/hypotheses.md", "worklog/test-manifest.json"):
                if not os.path.exists(os.path.join(folder, req)):
                    errs.append(
                        f"index.json[{i}]: hypothesized entry missing {tid.lower()}/{plat}/{req}"
                    )

        upstream = entry.get("upstream")
        if upstream is not None:
            if not isinstance(upstream, dict):
                errs.append(f"index.json[{i}]: 'upstream' must be a JSON object")
            else:
                up_status = upstream.get("status", "not_submitted")
                if up_status not in VALID_UPSTREAM_STATUSES:
                    errs.append(
                        f"index.json[{i}]: invalid upstream.status '{up_status}' "
                        f"(expected one of {sorted(VALID_UPSTREAM_STATUSES)})"
                    )
                pr_url = upstream.get("pr_url")
                if pr_url is not None and (
                    not isinstance(pr_url, str) or not pr_url.startswith("https://")
                ):
                    errs.append(
                        f"index.json[{i}]: upstream.pr_url must be null or an https:// URL"
                    )
                assigned_id = upstream.get("assigned_id")
                if assigned_id is not None and (
                    not isinstance(assigned_id, str) or not UPSTREAM_ID_RE.match(assigned_id)
                ):
                    errs.append(
                        f"index.json[{i}]: upstream.assigned_id '{assigned_id}' "
                        f"must be null or an assigned TRR#### ID (not TRR0000)"
                    )

    return trrs, errs


def main():
    ap = argparse.ArgumentParser(description="Lint Technique Research Reports.")
    ap.add_argument("reports", nargs="*", help="Specific README.md report file(s) to lint")
    ap.add_argument(
        "--no-index",
        action="store_true",
        help="Skip research/index.json checks (used for staged upstream copies)",
    )
    ap.add_argument(
        "--skip-ddm-hash",
        action="store_true",
        help="Do not require PNG tEXt hash matching JSON",
    )
    ap.add_argument(
        "--new-id",
        action="store_true",
        help="Generate a fresh 6-hex short-GUID local TRR ID (e.g., TRR4F8A2C) and exit",
    )
    args = ap.parse_args()

    if args.new_id:
        while True:
            token = secrets.token_hex(3).upper()
            if any(c in "ABCDEF" for c in token):
                print(f"TRR{token}")
                return 0

    platforms = load_platforms()
    total_errs = 0
    index = None

    if not args.no_index:
        index, idx_errs = lint_index(platforms)
        if idx_errs:
            total_errs += len(idx_errs)
            print(f"\nFAIL  research/index.json  ({len(idx_errs)} issue(s))")
            for e in idx_errs:
                print(f"    - {e}")
        else:
            print("OK    research/index.json")

    reports = args.reports or sorted(
        glob.glob(os.path.join(RESEARCH, "trr*", "*", "README.md"))
    )

    if not reports:
        print("No assembled TRR README.md files found — structural/style lint skipped.")
    else:
        for path in reports:
            rel, errs = lint_report(
                path,
                platforms,
                index=None if args.no_index else index,
                skip_ddm_hash=args.skip_ddm_hash,
            )
            if errs:
                total_errs += len(errs)
                print(f"\nFAIL  {rel}  ({len(errs)} issue(s))")
                for e in errs:
                    print(f"    - {e}")
            else:
                print(f"OK    {rel}")

    print()
    if total_errs:
        print(f"TRR lint failed: {total_errs} issue(s).")
        return 1
    print(f"TRR lint passed ({len(reports)} assembled report(s) checked).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
