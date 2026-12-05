# ScamSentry

Synthetic-message scam detection prototype. No real communications are ingested. See [Linear project](https://linear.app/goldiemoster/project/scamsentry-senior-scam-protection-596fe7ee3aab).

## Development

Use Python 3.12 and Node.js 22. See [engineering gates](docs/engineering-gates.md) for dependency resolution, locked installs and verification commands. Install uv 0.10.0 for Python dependency management.

Backend (install from committed locks):
```sh
cd backend
python -m venv .venv
# Activate .venv (Windows: .venv\Scripts\activate)
uv pip sync --require-hashes requirements-dev.lock
python -m pytest -q --cov=app --cov-branch
python -m app.security # locally provision a 24-hour token; keep private
uvicorn app.main:app --reload --no-access-log --no-proxy-headers
```

Frontend (install from committed lock):
```sh
cd frontend
npm ci
npm run build
npm run dev
```

Open http://localhost:5173. Vite proxies /api to http://127.0.0.1:8000.
CI requires committed lockfiles and runs tests, builds and security checks without deploying.

**Safety:** heuristic risk scores are not probabilities or proof of safety. Use synthetic messages only; local token authentication and consent are implemented; production identity, Gmail and SMS access are not implemented. Do not expose development servers publicly. See [SECURITY.md](SECURITY.md).

Paste the local token into the UI and explicitly grant synthetic analysis consent. See [threat model](docs/threat-model.md).

Local maintenance: run `python -m app.security --purge-expired` to remove expired accounts and their consent events. Use a private database directory and OS permissions. No remote deployment is supported.

Current architecture and Phase 3A.5 behavior: [architecture](docs/architecture.md), [hardening](docs/phase3a5-hardening.md). Legacy simulated mailbox connections must be explicitly reauthorized after the permission-policy migration. Use the server status refresh to confirm effective permissions. CI also verifies main pushes and runs a local browser/axe test; branch protection remains owner-controlled.
