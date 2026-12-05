# Phase 0 engineering gates

Baseline: Python 3.12 and Node 22; npm and uv (resolver 0.10.0).
Use synthetic fixtures only. No deployment or production credentials.

## Dependency workflow

Run from backend:
```sh
uv pip compile --universal --python-version 3.12 --generate-hashes requirements.txt -o requirements.lock
uv pip compile --universal --python-version 3.12 --generate-hashes -c requirements.lock requirements-dev.txt -o requirements-dev.lock
python -m venv .venv
# Activate the virtual environment using your OS-specific command.
uv pip sync --require-hashes requirements-dev.lock
python -m pytest -q --cov=app --cov-branch --cov-report=term-missing --cov-fail-under=85
uvx ruff check --select E9,F63,F7,F82 app tests
uvx pip-audit --disable-pip --require-hashes -r requirements-dev.lock
```

Run from frontend:
```sh
npm install --package-lock-only --ignore-scripts --no-fund
npm ci --no-fund
npm run build
npm audit --audit-level=high
```

Commit reviewed lockfiles; ordinary installs should use the locks, not regenerate them.
When manifests change, regenerate both Python locks or the npm lock as appropriate and review transitive changes.
CI can bootstrap missing locks and upload them as review artifacts; the lockfile-presence gates intentionally fail until those files are committed.
CI never writes to the repository and never deploys. The bootstrap artifacts are not substitutes for committed locks.

## Owner checklist before merging

- Review generated locks and dependency audit findings; remediate high/critical findings.
- Require the backend, frontend and secrets jobs on main via repository Settings > Rules > Rulesets (or branch protection). Require pull requests; block force pushes and deletion. Do not configure auto-merge.
- Review action versions; prefer full immutable commit SHAs for third-party actions.
- Confirm GitHub Actions checks have completed successfully. A queued or skipped run is not a pass.
- Verify a fresh install from committed locks and a successful frontend production build.

Dependabot configuration is included for review; enablement and repository settings remain owner-controlled.
No production security or privacy claims are made by passing these gates.
