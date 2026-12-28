# Local Platform & Contributor Files

Store local, non-committed workspace configuration here:
- Per-platform test credentials (e.g., `env/snow.env`, `env/aws.env`).
- Local contributor attribution (`env/contributor.json`), created by running `python3 tools/setup_contributor.py`.

All `*.env`, `.env*`, `*_state.json`, and `contributor.json` files in this directory are gitignored by `.gitignore` and must never be committed.
