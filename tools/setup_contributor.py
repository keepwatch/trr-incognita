#!/usr/bin/env python3
"""
Contributor Setup — configure per-author attribution for TRRs and Sigma rules.

Writes a gitignored local profile to `env/contributor.json` so every researcher
using this repository gets their own name/handle stamped into new TRRs, Sigma
rules, and staged upstream bundles without modifying tracked config files.

Usage:
    # Interactive setup (reads defaults from existing profile or git config)
    python3 tools/setup_contributor.py

    # Non-interactive setup
    python3 tools/setup_contributor.py \\
        --name "Jordan Anderson" \\
        --handle keepwatch \\
        --email jordan@thrivingdefense.com \\
        --set-git-config

    # Inspect current contributor profile
    python3 tools/setup_contributor.py --show
"""

import argparse
import json
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTRIBUTOR_PATH = os.path.join(REPO, "env", "contributor.json")

PLACEHOLDER_CONTRIBUTORS = {
    "research contributor",
    "contributor name",
    "full name (@handle)",
    "your name",
    "tbd",
    "todo",
    "author",
    "none",
    "n/a",
}


def normalize_handle(handle):
    if not handle:
        return ""
    return handle.strip().lstrip("@")


def format_display(name, handle="", display=""):
    if display and display.strip():
        return display.strip()
    name = (name or "").strip()
    handle = normalize_handle(handle)
    if name and handle:
        return f"{name} (@{handle})"
    if name:
        return name
    if handle:
        return f"@{handle}"
    return ""


def is_placeholder(value):
    cleaned = (value or "").strip().lower()
    if not cleaned:
        return True
    if cleaned in PLACEHOLDER_CONTRIBUTORS:
        return True
    if cleaned.startswith("<") and cleaned.endswith(">"):
        return True
    return False


def _run_cmd(args):
    try:
        res = subprocess.run(
            args,
            cwd=REPO,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def detect_defaults():
    existing = load_contributor() or {}
    name = existing.get("name") or _run_cmd(["git", "config", "user.name"])
    email = existing.get("email") or _run_cmd(["git", "config", "user.email"])
    handle = existing.get("handle") or ""
    if not handle:
        handle = normalize_handle(_run_cmd(["gh", "api", "user", "--jq", ".login"]))
    display = existing.get("display") or ""
    return {
        "name": name,
        "handle": normalize_handle(handle),
        "email": email,
        "display": display,
    }


def load_contributor():
    """Load contributor metadata from env/contributor.json or TRR_CONTRIBUTOR."""
    if os.path.exists(CONTRIBUTOR_PATH):
        try:
            with open(CONTRIBUTOR_PATH, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                name = (data.get("name") or "").strip()
                handle = normalize_handle(data.get("handle") or "")
                email = (data.get("email") or "").strip()
                display = format_display(name, handle, data.get("display") or "")
                if display and not is_placeholder(display):
                    return {
                        "name": name,
                        "handle": handle,
                        "email": email,
                        "display": display,
                        "source": os.path.relpath(CONTRIBUTOR_PATH, REPO),
                    }
        except (OSError, ValueError):
            pass

    env_val = (os.environ.get("TRR_CONTRIBUTOR") or "").strip()
    if env_val and not is_placeholder(env_val):
        return {
            "name": env_val,
            "handle": "",
            "email": (os.environ.get("TRR_CONTRIBUTOR_EMAIL") or "").strip(),
            "display": env_val,
            "source": "TRR_CONTRIBUTOR",
        }

    return None


def get_contributor_display():
    profile = load_contributor()
    return profile["display"] if profile else None


def save_contributor(name, handle="", email="", display=""):
    handle = normalize_handle(handle)
    resolved_display = format_display(name, handle, display)
    if is_placeholder(resolved_display):
        raise ValueError(
            "Contributor name/display cannot be empty or a placeholder value."
        )

    profile = {
        "name": (name or "").strip(),
        "handle": handle,
        "email": (email or "").strip(),
        "display": resolved_display,
    }
    os.makedirs(os.path.dirname(CONTRIBUTOR_PATH), exist_ok=True)
    with open(CONTRIBUTOR_PATH, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(profile, fh, indent=2)
        fh.write("\n")
    return profile


def apply_git_config(name, email):
    if name:
        subprocess.run(
            ["git", "config", "--local", "user.name", name],
            cwd=REPO,
            check=True,
        )
    if email:
        subprocess.run(
            ["git", "config", "--local", "user.email", email],
            cwd=REPO,
            check=True,
        )


def _prompt(label, default=""):
    suffix = f" [{default}]" if default else ""
    try:
        ans = input(f"{label}{suffix}: ").strip()
    except EOFError:
        ans = ""
    return ans if ans else default


def main():
    ap = argparse.ArgumentParser(
        description="Configure your local contributor identity for TRRs and Sigma rules."
    )
    ap.add_argument("--name", help="Full name (e.g., 'Jane Doe')")
    ap.add_argument("--handle", help="GitHub or community handle (with or without @)")
    ap.add_argument("--email", help="Email address for git commits / contributor metadata")
    ap.add_argument(
        "--display",
        help="Explicit display string (defaults to '<Name> (@<handle>)' or '<Name>')",
    )
    ap.add_argument(
        "--set-git-config",
        action="store_true",
        help="Also set repo-local git user.name and user.email",
    )
    ap.add_argument(
        "--show",
        action="store_true",
        help="Print the configured contributor profile and exit",
    )
    ap.add_argument(
        "--check",
        action="store_true",
        help="Exit 0 if a contributor profile is configured, else exit 1",
    )
    args = ap.parse_args()

    if args.show or args.check:
        profile = load_contributor()
        if not profile:
            if args.show:
                print(
                    "No contributor configured. Run: python3 tools/setup_contributor.py",
                    file=sys.stderr,
                )
            return 1
        if args.show:
            print(json.dumps(profile, indent=2))
        return 0

    non_interactive = any(
        val is not None for val in (args.name, args.handle, args.email, args.display)
    )

    if non_interactive:
        defaults = detect_defaults()
        name = args.name if args.name is not None else defaults["name"]
        handle = args.handle if args.handle is not None else defaults["handle"]
        email = args.email if args.email is not None else defaults["email"]
        display = args.display if args.display is not None else ""
        set_git = args.set_git_config
    else:
        print("Configure local contributor profile (saved to gitignored env/contributor.json)\n")
        defaults = detect_defaults()
        name = _prompt("Full name", defaults["name"])
        handle = normalize_handle(_prompt("GitHub handle (optional, without @)", defaults["handle"]))
        email = _prompt("Email address (optional)", defaults["email"])
        suggested_display = format_display(name, handle)
        display = _prompt(
            "Attribution display string for TRR Contributors & Sigma author",
            suggested_display,
        )
        git_ans = _prompt("Also set repo-local git user.name and user.email? (y/N)", "N")
        set_git = git_ans.lower() in ("y", "yes")

    try:
        profile = save_contributor(name=name, handle=handle, email=email, display=display)
    except ValueError as exc:
        sys.exit(f"setup_contributor: {exc}")

    if set_git:
        apply_git_config(profile["name"], profile["email"])

    rel_path = os.path.relpath(CONTRIBUTOR_PATH, REPO)
    print(f"Saved contributor profile to {rel_path}:")
    print(f"  Display: {profile['display']}")
    if profile["email"]:
        print(f"  Email:   {profile['email']}")
    if set_git:
        print("  Git:     updated repo-local user.name and user.email")
    return 0


if __name__ == "__main__":
    sys.exit(main())
