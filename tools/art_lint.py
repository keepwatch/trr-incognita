#!/usr/bin/env python3
"""
Atomic Red Team YAML Linter — offline schema and hygiene validator for atomics/.

Checks every atomics/<ATT&CK-ID>/<ATT&CK-ID>.yaml (or specified YAML files) for:
  1. Valid YAML with required top-level keys: attack_technique, display_name, atomic_tests.
  2. attack_technique matches the directory and filename (when under atomics/).
  3. Each test has name, description, supported_platforms (valid ART enum values),
     and a well-formed executor (bash, sh, powershell, command_prompt, or manual).
  4. All #{arg} placeholders in command/cleanup_command/prereq_command/get_prereq_command
     are declared in input_arguments (excluding PathToAtomicsFolder).
  5. Unique test names and unique auto_generated_guid values (if present).
  6. Referenced src/ helper scripts exist on disk.
  7. Hygiene checks: flags obvious hardcoded bearer tokens or non-placeholder
     .service-now.com hostnames, and warns when non-manual tests lack cleanup_command.

Usage:
    python3 tools/art_lint.py
    python3 tools/art_lint.py atomics/T1213/T1213.yaml
"""

import argparse
import glob
import os
import re
import sys

try:
    import yaml
except ImportError:
    sys.exit("art_lint: PyYAML is required. Install with: pip install -r requirements.txt")

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATOMICS = os.path.join(REPO, "atomics")

VALID_PLATFORMS = {
    "windows",
    "macos",
    "linux",
    "office-365",
    "azure-ad",
    "google-workspace",
    "saas",
    "iaas",
    "containers",
    "iaas:aws",
    "iaas:azure",
    "iaas:gcp",
}
VALID_EXECUTORS = {"bash", "sh", "powershell", "command_prompt", "manual"}
VALID_ARG_TYPES = {"string", "path", "url", "integer", "float"}

TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
ARG_REF_RE = re.compile(r"#\{([A-Za-z0-9_]+)\}")
SRC_FILE_RE = re.compile(r"(?:#\{source_dir\}|src)/([A-Za-z0-9_.-]+)")
BEARER_SECRET_RE = re.compile(r"Bearer\s+eyJ[A-Za-z0-9_-]{10,}")
SNOW_HOST_RE = re.compile(r"https?://([a-z0-9-]+)\.service-now\.com", re.IGNORECASE)
ALLOWED_SNOW_PLACEHOLDERS = {
    "dev00000",
    "example",
    "your-instance",
    "instance",
    "test-instance",
    "www",  # ServiceNow SOAP XML namespaces (http://www.service-now.com/...)
}


def lint_yaml(path):
    errs = []
    warns = []
    rel = os.path.relpath(path, REPO)
    folder = os.path.dirname(os.path.abspath(path))
    stem = os.path.splitext(os.path.basename(path))[0]
    parent_dir = os.path.basename(folder)

    try:
        with open(path, encoding="utf-8") as fh:
            raw_text = fh.read()
        doc = yaml.safe_load(raw_text)
    except Exception as exc:  # noqa: BLE001
        return rel, [f"YAML parse error: {exc}"], []

    if not isinstance(doc, dict):
        return rel, ["top-level YAML document must be a mapping"], []

    # 1. Top-level fields
    tech = doc.get("attack_technique")
    if not isinstance(tech, str) or not TECHNIQUE_RE.match(tech):
        errs.append(f"invalid or missing attack_technique: '{tech}'")
    else:
        if os.path.commonpath([os.path.abspath(path), os.path.abspath(ATOMICS)]) == os.path.abspath(ATOMICS):
            if stem != tech or parent_dir != tech:
                errs.append(
                    f"path '{parent_dir}/{stem}.yaml' does not match attack_technique '{tech}'"
                )

    if not isinstance(doc.get("display_name"), str) or not doc["display_name"].strip():
        errs.append("missing or empty display_name")

    tests = doc.get("atomic_tests")
    if not isinstance(tests, list) or not tests:
        errs.append("atomic_tests must be a non-empty list")
        return rel, errs, warns

    # 7. File-wide hygiene checks
    if BEARER_SECRET_RE.search(raw_text):
        errs.append("hardcoded JWT/Bearer token detected; use environment variables")
    for match in SNOW_HOST_RE.finditer(raw_text):
        sub = match.group(1).lower()
        if sub not in ALLOWED_SNOW_PLACEHOLDERS:
            errs.append(
                f"non-placeholder ServiceNow hostname '{sub}.service-now.com' found; "
                f"use a placeholder like dev00000.service-now.com"
            )

    seen_names = set()
    seen_guids = set()

    for idx, test in enumerate(tests, 1):
        prefix = f"test[{idx}]"
        if not isinstance(test, dict):
            errs.append(f"{prefix}: test entry must be a mapping")
            continue

        name = test.get("name")
        if not isinstance(name, str) or not name.strip():
            errs.append(f"{prefix}: missing or empty name")
        else:
            prefix = f"test[{idx}] '{name}'"
            if name in seen_names:
                errs.append(f"{prefix}: duplicate test name")
            seen_names.add(name)

        guid = test.get("auto_generated_guid")
        if guid is not None:
            if not isinstance(guid, str) or not re.match(
                r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
                guid.lower(),
            ):
                errs.append(f"{prefix}: malformed auto_generated_guid '{guid}'")
            elif guid.lower() in seen_guids:
                errs.append(f"{prefix}: duplicate auto_generated_guid '{guid}'")
            else:
                seen_guids.add(guid.lower())

        desc = test.get("description")
        if not isinstance(desc, str) or not desc.strip():
            errs.append(f"{prefix}: missing or empty description")

        plats = test.get("supported_platforms")
        if not isinstance(plats, list) or not plats:
            errs.append(f"{prefix}: supported_platforms must be a non-empty list")
        else:
            for p in plats:
                if p not in VALID_PLATFORMS:
                    errs.append(
                        f"{prefix}: invalid supported_platform '{p}' "
                        f"(valid: {sorted(VALID_PLATFORMS)})"
                    )

        # Input arguments
        input_args = test.get("input_arguments") or {}
        if not isinstance(input_args, dict):
            errs.append(f"{prefix}: input_arguments must be a mapping")
            input_args = {}
        else:
            for arg_name, spec in input_args.items():
                if not isinstance(spec, dict):
                    errs.append(f"{prefix}: input_argument '{arg_name}' must be a mapping")
                    continue
                if not spec.get("description"):
                    errs.append(f"{prefix}: input_argument '{arg_name}' missing description")
                atype = str(spec.get("type", "")).lower()
                if atype not in VALID_ARG_TYPES:
                    errs.append(
                        f"{prefix}: input_argument '{arg_name}' invalid type '{atype}'"
                    )
                if "default" not in spec:
                    errs.append(f"{prefix}: input_argument '{arg_name}' missing default")
                elif spec["default"] is not None:
                    dval = spec["default"]
                    if atype in ("string", "path", "url") and not isinstance(dval, str):
                        errs.append(
                            f"{prefix}: input_argument '{arg_name}' has type '{atype}' "
                            f"but non-string default {dval!r} (quote numeric strings in YAML)"
                        )
                    elif atype == "integer" and (isinstance(dval, bool) or not isinstance(dval, int)):
                        errs.append(
                            f"{prefix}: input_argument '{arg_name}' has type 'integer' "
                            f"but non-integer default {dval!r}"
                        )

        # Executor
        executor = test.get("executor")
        if not isinstance(executor, dict):
            errs.append(f"{prefix}: missing executor mapping")
            executor = {}
        else:
            ex_name = executor.get("name")
            if ex_name not in VALID_EXECUTORS:
                errs.append(f"{prefix}: invalid executor.name '{ex_name}'")
            if ex_name == "manual":
                if not executor.get("steps"):
                    errs.append(f"{prefix}: manual executor requires 'steps'")
            else:
                if not executor.get("command"):
                    errs.append(f"{prefix}: executor '{ex_name}' requires 'command'")
                if not executor.get("cleanup_command"):
                    warns.append(f"{prefix}: no cleanup_command specified")

        # Collect all command/step strings to verify #{arg} placeholders and src/ files
        text_fields = []
        for field in ("command", "cleanup_command", "steps"):
            val = executor.get(field)
            if isinstance(val, str):
                text_fields.append(val)
        for dep in test.get("dependencies") or []:
            if isinstance(dep, dict):
                for field in ("prereq_command", "get_prereq_command"):
                    val = dep.get(field)
                    if isinstance(val, str):
                        text_fields.append(val)

        combined = "\n".join(text_fields)
        for ref in sorted(set(ARG_REF_RE.findall(combined))):
            if ref not in input_args and ref != "PathToAtomicsFolder":
                errs.append(
                    f"{prefix}: placeholder '#{{{ref}}}' not declared in input_arguments"
                )

        for src_file in sorted(set(SRC_FILE_RE.findall(combined))):
            src_path = os.path.join(folder, "src", src_file)
            if not os.path.exists(src_path):
                errs.append(
                    f"{prefix}: referenced helper file missing: src/{src_file}"
                )

    return rel, errs, warns


def main():
    ap = argparse.ArgumentParser(description="Lint Atomic Red Team YAML files.")
    ap.add_argument("files", nargs="*", help="Specific YAML file(s) to lint")
    args = ap.parse_args()

    files = args.files or sorted(glob.glob(os.path.join(ATOMICS, "*", "*.yaml")))
    if not files:
        print("No Atomic Red Team YAML files found under atomics/ — nothing to lint.")
        return 0

    total_errs = 0
    total_warns = 0
    for path in files:
        rel, errs, warns = lint_yaml(path)
        total_warns += len(warns)
        if errs:
            total_errs += len(errs)
            print(f"\nFAIL  {rel}  ({len(errs)} error(s), {len(warns)} warning(s))")
            for e in errs:
                print(f"    - [ERR]  {e}")
            for w in warns:
                print(f"    - [WARN] {w}")
        else:
            suffix = f"  ({len(warns)} warning(s))" if warns else ""
            print(f"OK    {rel}{suffix}")
            for w in warns:
                print(f"    - [WARN] {w}")

    print()
    if total_errs:
        print(f"ART lint failed: {total_errs} error(s), {total_warns} warning(s).")
        return 1
    print(f"ART lint passed: {len(files)} file(s) valid ({total_warns} warning(s)).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
