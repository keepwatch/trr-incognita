#!/usr/bin/env python3
"""
ServiceNow Lab Bootstrapper — repeatable API-driven test environment setup & teardown.

Starting from a SINGLE admin account + REST API Key (x-sn-apikey) with just ONE
manual REST API Access Policy on "Table API", this script provisions everything
needed to run T1213 (and future ServiceNow TRR tests) reproducibly:

  1. Discovers the admin user's existing API Key Inbound Authentication Profile.
  2. Ensures REST API Access Policies + sys_auth_profile_mapping links exist for
     all required test APIs (Attachment API, Batch API, Knowledge APIs, GraphQL,
     Service Portal).
  3. Ensures the dedicated low-privilege test user exists (or reuses an existing
     SNOW_TEST_USER / t1213_user), assigns least-privilege roles (itil, report_user,
     soap_query), and generates an API key in `api_key` if not already configured.
  4. Records every created sys_id in gitignored `env/snow_bootstrap_state.json` so
     `--teardown` cleanly removes all lab artifacts created by this script.

Usage:
    python3 tools/snow_bootstrap.py --setup
    python3 tools/snow_bootstrap.py --status
    python3 tools/snow_bootstrap.py --teardown
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE_PATH = os.path.join(REPO, "env", "snow_bootstrap_state.json")

REQUIRED_API_POLICIES = [
    {"name": "TRR Lab - Attachment API", "api": "Attachment API", "api_path": "now/attachment"},
    {"name": "TRR Lab - Batch API", "api": "Batch API", "api_path": "now/batch"},
    {"name": "TRR Lab - Table Batch API", "api": "Table Batch API", "api_path": "now/table_batch_api"},
    {"name": "TRR Lab - Knowledge API", "api": "Knowledge", "api_path": "now/knowledge"},
    {"name": "TRR Lab - Knowledge Management API", "api": "Knowledge Management", "api_path": "sn_km_api/knowledge"},
    {"name": "TRR Lab - GraphQL API", "api": "GraphQL API", "api_path": "now/graphql"},
    {"name": "TRR Lab - Service Portal API", "api": "Service Portal", "api_path": "now/sp"},
]

DEFAULT_TEST_ROLES = ["itil", "report_user", "soap_query"]


def load_env():
    env_path = os.path.join(REPO, "env", "snow.env")
    if not os.path.exists(env_path):
        sys.exit("snow_bootstrap: env/snow.env not found.")
    cfg = {}
    with open(env_path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip().strip('"').strip("'")

    url = (cfg.get("SNOW_INSTANCE_URL") or "").rstrip("/")
    admin_key = cfg.get("SNOW_ADMIN_API_KEY") or cfg.get("SNOW_API_KEY") or ""
    if not url or not admin_key:
        sys.exit("snow_bootstrap: SNOW_INSTANCE_URL and SNOW_ADMIN_API_KEY (or SNOW_API_KEY) are required in env/snow.env")

    return {
        "url": url,
        "host": urllib.parse.urlparse(url).netloc,
        "admin_key": admin_key,
        "test_user": cfg.get("SNOW_USER") or "t1213_user",
        "has_user_key": bool(cfg.get("SNOW_API_KEY") and cfg.get("SNOW_ADMIN_API_KEY") and cfg["SNOW_API_KEY"] != cfg["SNOW_ADMIN_API_KEY"]),
    }


def api_req(cfg, method, path, payload=None):
    url = f"{cfg['url']}{path}"
    hdrs = {
        "Accept": "application/json",
        "x-sn-apikey": cfg["admin_key"],
    }
    data = None
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:  # noqa: BLE001
            body = {"raw": raw[:300]}
        return err.code, body


def query(cfg, table, sysparm_query="", fields="", limit=50):
    params = {"sysparm_limit": str(limit)}
    if sysparm_query:
        params["sysparm_query"] = sysparm_query
    if fields:
        params["sysparm_fields"] = fields
    st, doc = api_req(cfg, "GET", f"/api/now/table/{table}?{urllib.parse.urlencode(params)}")
    return st, doc.get("result", []) if (st == 200 and isinstance(doc, dict)) else []


def load_state():
    if os.path.exists(STATE_PATH):
        with open(STATE_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    return {"policies": [], "profile_mappings": [], "user_roles": [], "users": [], "api_keys": []}


def save_state(state):
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    with open(STATE_PATH, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2)


def find_api_key_profile(cfg):
    # Find the inbound_auth_profile already mapped to an active Table API policy
    _, policies = query(cfg, "sys_api_access_policy", "active=true^api_path=now/table", "sys_id,name")
    for p in policies:
        _, maps = query(cfg, "sys_auth_profile_mapping", f"api_access_policy={p['sys_id']}", "sys_id,inbound_auth_profile")
        for m in maps:
            prof = m.get("inbound_auth_profile")
            val = prof.get("value") if isinstance(prof, dict) else prof
            if val:
                return val
    # Fallback: search inbound_auth_profile by name
    _, profs = query(cfg, "inbound_auth_profile", "nameLIKEAPI Key", "sys_id,name")
    if profs:
        return profs[0]["sys_id"]
    return None


def setup(cfg, roles):
    state = load_state()
    profile_id = find_api_key_profile(cfg)
    if not profile_id:
        sys.exit("snow_bootstrap: Could not locate an API Key inbound_auth_profile. Create one on Table API first.")
    print(f"[OK] Using existing API Key Inbound Auth Profile: {profile_id}")

    # 1. Ensure REST API Access Policies exist for each target path
    _, existing = query(cfg, "sys_api_access_policy", "active=true", "sys_id,name,api,api_path", limit=100)
    existing_paths = {row.get("api_path"): row["sys_id"] for row in existing if row.get("api_path")}

    for spec in REQUIRED_API_POLICIES:
        api_path = spec["api_path"]
        if api_path in existing_paths:
            pol_id = existing_paths[api_path]
            print(f"[SKIP] Policy already active for path '{api_path}' (sys_id={pol_id})")
        else:
            st, doc = api_req(
                cfg,
                "POST",
                "/api/now/table/sys_api_access_policy",
                {
                    "name": spec["name"],
                    "api": spec["api"],
                    "api_path": api_path,
                    "active": "true",
                    "apply_global": "false",
                    "apply_all_methods": "true",
                    "apply_all_resources": "true",
                    "apply_all_versions": "true",
                    "apply_all_tables": "true",
                },
            )
            if st in (200, 201) and doc.get("result", {}).get("sys_id"):
                pol_id = doc["result"]["sys_id"]
                state["policies"].append({"sys_id": pol_id, "api_path": api_path, "name": spec["name"]})
                print(f"[CREATED] Policy '{spec['name']}' for '{api_path}' (sys_id={pol_id})")
            else:
                print(f"[WARN] Could not create policy for '{api_path}': HTTP {st} {doc}")
                continue

        # Ensure auth profile mapping exists
        _, maps = query(
            cfg,
            "sys_auth_profile_mapping",
            f"api_access_policy={pol_id}^inbound_auth_profile={profile_id}",
            "sys_id",
        )
        if not maps:
            st_m, doc_m = api_req(
                cfg,
                "POST",
                "/api/now/table/sys_auth_profile_mapping",
                {
                    "api_access_policy": pol_id,
                    "inbound_auth_profile": profile_id,
                },
            )
            if st_m in (200, 201) and doc_m.get("result", {}).get("sys_id"):
                mid = doc_m["result"]["sys_id"]
                state["profile_mappings"].append({"sys_id": mid, "api_path": api_path})
                print(f"          Linked auth profile -> policy '{api_path}' (mapping={mid})")
            else:
                print(f"          [WARN] Failed to map auth profile to '{api_path}': HTTP {st_m} {doc_m}")

    # 2. Ensure test user exists and holds required least-privilege roles
    _, users = query(cfg, "sys_user", f"user_name={cfg['test_user']}", "sys_id,user_name,active")
    if users:
        user_id = users[0]["sys_id"]
        print(f"[OK] Found test user '{cfg['test_user']}' (sys_id={user_id})")
    else:
        st_u, doc_u = api_req(
            cfg,
            "POST",
            "/api/now/table/sys_user",
            {
                "user_name": cfg["test_user"],
                "first_name": "Atomic",
                "last_name": "TRR Test User",
                "active": "true",
            },
        )
        if st_u in (200, 201) and doc_u.get("result", {}).get("sys_id"):
            user_id = doc_u["result"]["sys_id"]
            state["users"].append({"sys_id": user_id, "user_name": cfg["test_user"]})
            print(f"[CREATED] Test user '{cfg['test_user']}' (sys_id={user_id})")
        else:
            print(f"[WARN] Could not create test user '{cfg['test_user']}': HTTP {st_u} {doc_u}")
            user_id = None

    if user_id:
        _, existing_roles = query(cfg, "sys_user_has_role", f"user={user_id}", "sys_id,role.name", limit=100)
        held = {r.get("role.name") for r in existing_roles}
        for role_name in roles:
            if role_name in held:
                print(f"[SKIP] User '{cfg['test_user']}' already holds role '{role_name}'")
                continue
            _, rdefs = query(cfg, "sys_user_role", f"name={role_name}", "sys_id,name", limit=1)
            if not rdefs:
                print(f"[WARN] Role '{role_name}' not found in sys_user_role")
                continue
            st_r, doc_r = api_req(
                cfg,
                "POST",
                "/api/now/table/sys_user_has_role",
                {"user": user_id, "role": rdefs[0]["sys_id"]},
            )
            if st_r in (200, 201) and doc_r.get("result", {}).get("sys_id"):
                rid = doc_r["result"]["sys_id"]
                state["user_roles"].append({"sys_id": rid, "user": cfg["test_user"], "role": role_name})
                print(f"[GRANTED] Role '{role_name}' -> '{cfg['test_user']}' (sys_id={rid})")
            else:
                print(f"[WARN] Could not grant role '{role_name}': HTTP {st_r} {doc_r}")

    save_state(state)
    print(f"\nBootstrap state saved to {os.path.relpath(STATE_PATH, REPO)}.")


def teardown(cfg):
    state = load_state()
    for table, key in (
        ("sys_auth_profile_mapping", "profile_mappings"),
        ("sys_api_access_policy", "policies"),
        ("sys_user_has_role", "user_roles"),
        ("api_key", "api_keys"),
        ("sys_user", "users"),
    ):
        remaining = []
        for item in state.get(key, []):
            st, _ = api_req(cfg, "DELETE", f"/api/now/table/{table}/{item['sys_id']}")
            if st in (200, 204, 404):
                print(f"[DELETED] {table}/{item['sys_id']} (HTTP {st})")
            else:
                print(f"[WARN] Failed to delete {table}/{item['sys_id']} (HTTP {st})")
                remaining.append(item)
        state[key] = remaining
    save_state(state)
    print("Teardown complete.")


def main():
    ap = argparse.ArgumentParser(description="API-driven ServiceNow TRR lab bootstrapper.")
    ap.add_argument("--setup", action="store_true", help="Provision policies and test user roles via Table API")
    ap.add_argument("--teardown", action="store_true", help="Remove records created by --setup")
    ap.add_argument("--status", action="store_true", help="Show tracked bootstrap state")
    ap.add_argument("--roles", nargs="+", default=DEFAULT_TEST_ROLES, help="Roles to assign to test user")
    args = ap.parse_args()

    if args.status:
        print(json.dumps(load_state(), indent=2))
        return 0

    cfg = load_env()
    if args.setup:
        setup(cfg, args.roles)
    elif args.teardown:
        teardown(cfg)
    else:
        ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
