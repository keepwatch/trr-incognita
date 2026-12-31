#!/usr/bin/env python3
"""Generate Insomnia (vanvleeta/insomnia) schema-2 indexes for trr-incognita.

Builds two local Insomnia sources from the confirmed repository state:
  1. ``data/trr-incognita/index.json`` (Type: library) — assembled/staged TRRs
     from ``research/index.json``.
  2. ``data/trr-incognita-opportunities/index.json`` (Type: coverage, containing
     public ``opportunity`` records) — Sigma rules under ``controls/sigma/``
     joined to canonical TRR procedure IDs.

Optionally writes ``local/config.json`` and patches ``js/data.js`` in a staged
Insomnia checkout so TRR and opportunity cards link directly to ``research/``
and ``controls/sigma/`` in this repository.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:
    print(
        "build_insomnia_index: PyYAML is required. Install with: pip install -r requirements.txt",
        file=sys.stderr,
    )
    sys.exit(2)


DEFAULT_REPO_URL = "https://github.com/keepwatch/trr-incognita"
LIBRARY_SOURCE_NAME = "TRR Incognita"
OPPORTUNITY_SOURCE_NAME = "TRR Incognita Opportunities"

# Matches e.g.:
#   TRR22BC53.SNOW.A
#   TRR22BC53.SNOW.B/C
#   TRR6AEB22.SNOW.B, D-M
#   TRR013EE1.SNOW.A–J
PROC_EXPR_RE = re.compile(
    r"\b(TRR[0-9A-F]{6})\.([A-Z0-9]+)\.([A-Z](?:[\s,/–—-]+[A-Z])*)\b"
)

CONTRIBUTORS_RE = re.compile(
    r"^\|\s*Contributors\s*\|\s*(.+?)\s*\|$", re.MULTILINE
)


def source_slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or "source"


def git_dates(repo_root: Path, rel_path: str) -> tuple[str | None, str | None]:
    """Return (first_commit_date, last_commit_date) as YYYY-MM-DD, if available."""
    try:
        out = subprocess.check_output(
            ["git", "log", "--format=%cs", "--", rel_path],
            cwd=str(repo_root),
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None, None
    dates = [line.strip() for line in out.splitlines() if line.strip()]
    if not dates:
        return None, None
    return dates[-1], dates[0]


def extract_contributors(readme_path: Path) -> list[str]:
    if not readme_path.exists():
        return []
    text = readme_path.read_text(encoding="utf-8", errors="replace")
    match = CONTRIBUTORS_RE.search(text)
    if not match:
        return []
    raw = match.group(1).strip()
    return [c.strip() for c in raw.split(",") if c.strip()]


def expand_procedure_refs(text: str, valid_procs: set[str]) -> list[str]:
    """Extract and expand TRR procedure IDs referenced in Sigma rule text."""
    found: list[str] = []
    seen: set[str] = set()
    cleaned = text.replace("`", "")

    for match in PROC_EXPR_RE.finditer(cleaned):
        trr_id, plat, spec = match.group(1), match.group(2), match.group(3)
        # Split on commas or slashes first, then expand A-M / A–M ranges.
        tokens = re.split(r"[,/]+", spec)
        for raw_tok in tokens:
            tok = raw_tok.strip()
            if not tok:
                continue
            range_match = re.fullmatch(r"([A-Z])\s*[-–—]\s*([A-Z])", tok)
            if range_match:
                start, end = ord(range_match.group(1)), ord(range_match.group(2))
                letters = [chr(c) for c in range(start, end + 1)] if start <= end else []
            elif re.fullmatch(r"[A-Z]", tok):
                letters = [tok]
            else:
                continue
            for letter in letters:
                proc_id = f"{trr_id}.{plat}.{letter}"
                if proc_id in valid_procs and proc_id not in seen:
                    seen.add(proc_id)
                    found.append(proc_id)

    return found


def build_indexes(repo_root: Path, repo_url: str) -> tuple[dict[str, Any], dict[str, Any]]:
    platforms_doc = json.loads((repo_root / "platforms.json").read_text(encoding="utf-8"))
    platforms_meta = platforms_doc.get("platforms", {})

    research_index = json.loads(
        (repo_root / "research" / "index.json").read_text(encoding="utf-8")
    )

    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    today_date = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")

    platform_map: dict[str, str] = {}
    trr_records: list[dict[str, Any]] = []
    valid_procs: set[str] = set()
    proc_to_trr: dict[str, dict[str, Any]] = {}

    for entry in research_index.get("trrs", []):
        if entry.get("status") not in {"assembled", "staged"}:
            continue
        trr_id = entry["id"]
        plat_code = entry["platform"].lower()
        plat_upper = plat_code.upper()
        plat_name = platforms_meta.get(plat_code, {}).get("name", plat_upper)
        platform_map[plat_name] = plat_code

        rel_readme = f"research/{trr_id.lower()}/{plat_code}/README.md"
        readme_path = repo_root / rel_readme
        pub_date, last_update = git_dates(repo_root, rel_readme)
        pub_date = pub_date or today_date
        last_update = last_update or pub_date

        procedures = entry.get("procedures", {})
        rec = {
            "id": trr_id,
            "title": entry["title"],
            "tactics": entry.get("tactics", []),
            "platforms": [plat_name],
            "external_ids": entry.get("external_ids", []),
            "contributors": extract_contributors(readme_path),
            "pub_date": pub_date,
            "last_update": last_update,
            "procedures": procedures,
            "url": rel_readme,
        }
        trr_records.append(rec)

        for letter in procedures:
            pid = f"{trr_id}.{plat_upper}.{letter}"
            valid_procs.add(pid)
            proc_to_trr[pid] = rec

    opportunity_records: list[dict[str, Any]] = []
    sigma_root = repo_root / "controls" / "sigma"
    if sigma_root.exists():
        for rule_path in sorted(sigma_root.rglob("*.yml")):
            docs = [
                d
                for d in yaml.safe_load_all(rule_path.read_text(encoding="utf-8"))
                if isinstance(d, dict)
            ]
            if not docs:
                continue
            data = docs[0]
            description = "\n".join(str(d.get("description", "")) for d in docs)
            matched_procs = expand_procedure_refs(description, valid_procs)
            if not matched_procs:
                continue

            rel_rule = rule_path.relative_to(repo_root).as_posix()
            raw_id = str(data.get("id", rule_path.stem)).replace("-", "").upper()[:8]
            opp_id = f"OPP-{raw_id}"

            # Derive platforms, tactics, and techniques from linked TRRs
            platforms_set: list[str] = []
            tactics_set: list[str] = []
            techniques_set: list[str] = []
            for pid in matched_procs:
                trr = proc_to_trr[pid]
                for p in trr["platforms"]:
                    if p not in platforms_set:
                        platforms_set.append(p)
                for t in trr["tactics"]:
                    if t not in tactics_set:
                        tactics_set.append(t)
                for tech in trr["external_ids"]:
                    if tech not in techniques_set:
                        techniques_set.append(tech)

            raw_date = data.get("date")
            if isinstance(raw_date, (dt.date, dt.datetime)):
                pub_date = raw_date.strftime("%Y-%m-%d")
            elif isinstance(raw_date, str) and raw_date.strip():
                pub_date = raw_date.strip().replace("/", "-")
            else:
                pub_date = git_dates(repo_root, rel_rule)[0] or today_date

            author = str(data.get("author", "")).strip()
            contributors = [a.strip() for a in author.split(",") if a.strip()] if author else []
            logsource = data.get("logsource", {}) or {}

            opportunity_records.append(
                {
                    "id": opp_id,
                    "title": str(data.get("title", rule_path.stem)).strip(),
                    "type": "opportunity",
                    "status": "Active",
                    "provider": "Sigma",
                    "provider_details": {
                        "service": str(logsource.get("service", "")),
                        "level": str(data.get("level", "")),
                        "rule": rel_rule,
                    },
                    "platforms": platforms_set,
                    "tactics": tactics_set,
                    "techniques": techniques_set,
                    "procedures": matched_procs,
                    "contributors": contributors,
                    "pub_date": pub_date,
                    "last_update": pub_date,
                    "url": rel_rule,
                }
            )

    library_index = {
        "schema": 2,
        "generated": now_iso,
        "platforms": platform_map,
        "records": trr_records,
    }
    opportunities_index = {
        "schema": 2,
        "generated": now_iso,
        "platforms": platform_map,
        "records": opportunity_records,
    }
    return library_index, opportunities_index


def patch_insomnia_js(insomnia_dir: Path) -> None:
    """Patch js/data.js to honor custom relative ``url`` fields on TRRs and records."""
    data_js = insomnia_dir / "js" / "data.js"
    if not data_js.exists():
        raise FileNotFoundError(f"Insomnia js/data.js not found at {data_js}")

    content = data_js.read_text(encoding="utf-8")

    # 1. Preserve raw.url in normalizeTrr and normalizeRecord
    if "url:          raw.url" not in content:
        content = content.replace(
            "    sourceName,\n    procedureIds:",
            "    sourceName,\n    url:          raw.url || null,\n    procedureIds:",
            1,
        )
        content = content.replace(
            "    lastUpdate: raw.last_update || raw.pub_date || null,\n    sourceName,\n  };",
            "    lastUpdate: raw.last_update || raw.pub_date || null,\n    sourceName,\n    url:        raw.url || null,\n  };",
            1,
        )

    # 2. Prefer trr.url / rec.url in trrUrl() and recordUrl()
    old_trr_url = """export function trrUrl(trr, model) {
  const src = sourceByName(model, trr.sourceName);
  if (!src || !src._linkBase) return null;
  const platformDir = String(trr.platformShort || '').toLowerCase();
  return `${src._linkBase}/reports/${String(trr.id).toLowerCase()}/${platformDir}/README.md`;
}"""
    new_trr_url = """export function trrUrl(trr, model) {
  const src = sourceByName(model, trr.sourceName);
  if (!src || !src._linkBase) return null;
  if (trr.url) return `${src._linkBase}/${trr.url}`;
  const platformDir = String(trr.platformShort || '').toLowerCase();
  return `${src._linkBase}/reports/${String(trr.id).toLowerCase()}/${platformDir}/README.md`;
}"""

    old_rec_url = """export function recordUrl(rec, model) {
  const src = sourceByName(model, rec.sourceName);
  if (!src || !src._linkBase) return null;
  return `${src._linkBase}/records/${String(rec.id).toLowerCase()}/README.md`;
}"""
    new_rec_url = """export function recordUrl(rec, model) {
  const src = sourceByName(model, rec.sourceName);
  if (!src || !src._linkBase) return null;
  if (rec.url) return `${src._linkBase}/${rec.url}`;
  return `${src._linkBase}/records/${String(rec.id).toLowerCase()}/README.md`;
}"""

    if old_trr_url in content:
        content = content.replace(old_trr_url, new_trr_url, 1)
    if old_rec_url in content:
        content = content.replace(old_rec_url, new_rec_url, 1)

    data_js.write_text(content, encoding="utf-8")


def write_outputs(
    out_dir: Path,
    library_index: dict[str, Any],
    opportunities_index: dict[str, Any],
    repo_url: str,
    branch: str,
) -> None:
    lib_dir = out_dir / "data" / source_slug(LIBRARY_SOURCE_NAME)
    opp_dir = out_dir / "data" / source_slug(OPPORTUNITY_SOURCE_NAME)
    local_dir = out_dir / "local"

    lib_dir.mkdir(parents=True, exist_ok=True)
    opp_dir.mkdir(parents=True, exist_ok=True)
    local_dir.mkdir(parents=True, exist_ok=True)

    (lib_dir / "index.json").write_text(
        json.dumps(library_index, indent=2) + "\n", encoding="utf-8"
    )
    (opp_dir / "index.json").write_text(
        json.dumps(opportunities_index, indent=2) + "\n", encoding="utf-8"
    )

    config = {
        "schema": 1,
        "excludePlatforms": [],
        "sources": [
            {
                "Name": LIBRARY_SOURCE_NAME,
                "Type": "library",
                "Load": "local",
                "Repo": repo_url,
                "Branch": branch,
            },
            {
                "Name": OPPORTUNITY_SOURCE_NAME,
                "Type": "coverage",
                "Load": "local",
                "Repo": repo_url,
                "Branch": branch,
            },
        ],
    }
    (local_dir / "config.json").write_text(
        json.dumps(config, indent=2) + "\n", encoding="utf-8"
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build Insomnia schema-2 library and opportunity indexes."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to the trr-incognita repository root.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Target Insomnia site directory (writes local/config.json and data/*).",
    )
    parser.add_argument(
        "--repo-url",
        default=DEFAULT_REPO_URL,
        help="GitHub repository URL for clickable TRR and opportunity links.",
    )
    parser.add_argument(
        "--branch",
        default="main",
        help="Branch name used in GitHub blob links.",
    )
    parser.add_argument(
        "--patch-insomnia",
        type=Path,
        default=None,
        help="Optional path to an Insomnia checkout to patch js/data.js for custom URLs.",
    )
    args = parser.parse_args()

    library_index, opportunities_index = build_indexes(args.repo_root, args.repo_url)
    write_outputs(args.out_dir, library_index, opportunities_index, args.repo_url, args.branch)

    if args.patch_insomnia is not None:
        patch_insomnia_js(args.patch_insomnia)

    proc_count = sum(len(r["procedures"]) for r in library_index["records"])
    print(
        f"Built Insomnia indexes: {len(library_index['records'])} TRR(s), "
        f"{proc_count} procedure(s), {len(opportunities_index['records'])} opportunity record(s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
