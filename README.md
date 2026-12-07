# ScamSentry

Synthetic-message scam detection prototype. No real communications are ingested. See [Linear project](https://linear.app/goldiemoster/project/scamsentry-senior-scam-protection-596fe7ee3aab).

## Windows synthetic demo

From the repository root in Windows PowerShell, run the following command with Python 3.12 and Node.js 22.12 or newer in the 22.x series installed. The launcher installs the locked dependencies, builds the UI, and opens it at http://127.0.0.1:5173. The first install needs internet access. Leave the PowerShell window open during the demo.

```powershell
.\scripts\start-demo.ps1
```

Each launch creates a temporary database and provisions fresh **Owner** and **Recipient** accounts. The terminal displays a local access token, contact address, and separate confirmation key for each role. Keep those credentials private. Paste the owner's token into **Local access token** in the browser. Open the same local URL in a second window for the recipient and paste the recipient's token there. Select **Refresh trusted contacts** in each window.

1. **See an owner-only Gmail practice warning.** In the owner window, select **Grant analysis consent**. In **Gmail fixture mailbox**, select **Allow fixture Inbox scanning** and **Allow local fixture analysis**, then **Connect Gmail fixture mailbox**. Enable Gmail summary retention and Gmail fixture warnings. Select **Add Gmail practice message**, then look in **Personal alerts** for the high-risk warning labeled **Gmail fixture · Inbox only**. A warning indicates possible fraud.
2. **Create a separate warning for sharing.** In the owner's simulated mailbox, allow synthetic Inbox scanning, synthetic server processing, and minimal assessment retention. Select **Authorize simulated mailbox**, **Enable personal alerts**, **Add synthetic fixture**, and **Process simulated Inbox**. The trusted-contact warning selector uses this simulator.
3. **Enroll the recipient.** Enter the owner's separate confirmation key and select **Enable trusted contact sharing**. Enter the recipient's contact address, re-enter the owner's key, and select **Create invitation**. Copy the invitation code and verification phrase into the recipient window. Select **Find invitation**, enter the recipient's key, and accept. In the owner window, select **Refresh trusted contacts**, enter the owner's key, and select **Approve trusted contact**.
4. **Share and stop.** In **High-risk warning to share**, choose the simulated warning. Select **Preview shared warning**, review the recipient and information shown, then enter the owner's key and select **Confirm and share this warning**. Bring the recipient window forward and mark the warning received. In the owner window, select **Stop all sharing now**, then bring the recipient window forward again and verify the warning disappears. Revocation cannot recall information the recipient already saw or copied.

Press **Enter** in PowerShell to close the service and remove its temporary database. Running the launcher again starts a fresh session. To check startup, the scheduler and both accounts without opening a browser or displaying credentials, run `.\scripts\start-demo.ps1 -SmokeTest`. Moderated participant acceptance remains open.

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
