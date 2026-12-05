# ScamSentry

Synthetic-message scam detection prototype. No real communications are ingested. See [Linear project](https://linear.app/goldiemoster/project/scamsentry-senior-scam-protection-596fe7ee3aab).

## Development

Use Python 3.12 and Node.js 22. See [engineering gates](docs/engineering-gates.md) for dependency resolution, locked installs and verification commands. Install uv 0.10.0 for Python dependency management.

Backend (after generating or retrieving the reviewed locks):
```sh
cd backend
python -m venv .venv
# Activate .venv (Windows: .venv\Scripts\activate)
uv pip sync --require-hashes requirements-dev.lock
python -m pytest -q --cov=app --cov-branch
uvicorn app.main:app --reload
```

Frontend (after generating or retrieving the reviewed npm lock):
```sh
cd frontend
npm ci
npm run build
npm run dev
```

Open http://localhost:5173. Vite proxies /api to http://127.0.0.1:8000.
CI bootstraps missing locks as artifacts but deliberately fails the committed-lock gates until reviewed locks are committed.

**Safety:** heuristic risk scores are not probabilities or proof of safety. Use synthetic messages only; no authentication, production controls, Gmail or SMS access are implemented. Do not expose development servers publicly. See [SECURITY.md](SECURITY.md).
