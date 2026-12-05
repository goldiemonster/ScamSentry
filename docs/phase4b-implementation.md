# Phase 4B trusted contacts

This draft implements trusted contacts for ScamSentry’s local synthetic prototype. Warning delivery means an atomic SQLite receipt in the recipient’s local inbox. Recipient acknowledgement records receipt. It does not resolve the incident. Phase 4B defers escalation based on silence or missed acknowledgement.

## Implementation

| Subphase | Verified behavior |
| --- | --- |
| 4B.0 identity | An operator provisions a separate 256-bit confirmation key. The server stores digests of credentials, invitation material, and action- and target-bound challenges. Challenges expire after two minutes and are consumed in the same write transaction as the authorized action. Rotation replaces both credentials, disconnects affected trusted-contact relationships, and invalidates outstanding challenges and jobs. |
| 4B.1 authorization | Sharing starts disabled. The owner can stop all outgoing sharing in one action using their current access token. The transaction advances global consent, cancels pending and leased work, removes recipient receipts, and clears automatic permission. Resumption requires independent authorization and does not restore cancelled warnings. Pause, source-permission withdrawal, account deletion, and expiry also fence access. |
| 4B.2 enrollment | An invitation is restricted to a named synthetic account, has a random 256-bit single-use code and separate verification phrase, and expires in 15 minutes. Recipient redemption, independent recipient acceptance, and independent owner confirmation are distinct steps. An owner can have up to three current contacts or outstanding invitations. A recipient can opt out independently. |
| 4B.3 privacy | Each recipient warning contains an opaque notification ID, generated owner alias, generic assistance priority, UTC calendar day, fixed guidance code, and acknowledgement flag. Contact access conveys no owner account privileges. Owner audit history records action and time and omits alert content and recipient reading behavior. Audit rows are ordinary local records. |
| 4B.4 sharing policy | A manual high-risk (P0) share requires a fresh preview and confirmation scoped to that alert and contact. Automatic P0 sharing requires an independent grant and a 24-hour waiting period. Only newly received signals can qualify. The recipient-wide policy admits at most one group per 30-minute bucket and five in any rolling 24 hours across owners. Delivery also enforces the rolling limit after quiet-hour deferrals. Automatic delivery respects the recipient’s 22:00–07:00 local quiet hours without an override. |
| 4B.5 delivery | SQLite serializes eligibility checks, source retention, receipt creation and completion. Jobs carry relationship and global sharing generations. Reads, acknowledgements and delivery recheck both parties’ credential generations and current source permissions. A stable unique source-alert/relationship pair prevents duplicate delivery after replay and consent changes. A worker lease lasts 30 seconds. The job ends after at most five abandoned claims or 24 hours. |
| 4B.6 interfaces | Owner and recipient can enroll, manage sharing, preview and acknowledge a warning, and stop access using labelled controls and the keyboard. Recipient reads use `Cache-Control: no-store`. The browser polls while visible, clears content on failed revalidation or hiding the tab, and limits the lifetime of any previously fetched warning snapshot to 4.75 seconds from the request start. A person can retain a warning they already saw or copied. |
| 4B.7 acceptance | The local suite covers model-based authorization, forced consent interleavings, payload canaries, concurrent duplicate work, actual subprocess kills, and an end-to-end browser flow. Results appear below. |
| 4B.8 release review | A review identified the cross-owner quota, lifetime, repeat-share status, and stale enrollment slot gaps. Regression tests cover each correction. Human comprehension testing remains open. |

Invitation secrets and previews are short-lived. Pending delivery expires after 24 hours. The source alert and local receipt have a maximum of 30 days and audit events 90 days, subject to earlier withdrawal or account removal. Cancelled source/relationship pairs remain as deduplication records until their parent is removed. Recipient-wide rate counters contain recipient ID and operational timing, and expire after 24 hours.

## Local account provisioning

An ordinary account retains its default 24-hour lifetime. For a synthetic run that crosses the 24-hour automatic-sharing waiting period, the local operator must choose a longer account lifetime when issuing both parties’ separate confirmation keys. The operator can set up to seven days.

From `backend/`, run `python -m app.security` in the same local environment and with the same database path as the application. Enter the returned access token in the application and use **Refresh trusted contacts** to find the contact address. Run `python -m app.trusted_contacts CONTACT_ADDRESS --lifetime-days 3` in the trusted local terminal for each participant. Keep the access token and separate confirmation key separate. The key can be used through the local application, and the operator path is the only way to provision one.

## Acceptance results

Local validation on December 5, 2026 used Python 3.12, Node 22 for the build, and Chromium for the browser workflow.

| Gate | Measured result |
| --- | --- |
| Backend and existing coverage gate | 118 tests passed. Combined statement and branch coverage was 90.26% against the 85% floor. |
| Existing detection gates | 36 of 36 passed across all six partitions. The committed detection code, datasets and gate definitions match the base branch. |
| Authorization and consent | 128 modeled states and 10,000 cross-account reads. 10,000 separately forced claim/withdrawal interleavings, with 2,000 each for revocation, suspension, credential rotation, expiry, and account deletion. Zero unauthorized reads or post-withdrawal receipts. |
| Enrollment and escalation limits | 1,000 cases per gate for invitation replay, recipient substitution, bearer-only changes, step-up replay, unauthorized permission expansion, historical automatic escalation, unauthorized acknowledgement, and escalation during the cooling-off period. Zero violations. An additional 1,000 incorrect verification phrases were rejected. |
| Redaction and deduplication | 10,000 synthetic payload canaries and 10,000 duplicate replays produced zero leaks and zero duplicate receipts. Two concurrent workers produced exactly 200 receipts for 200 eligible alerts. |
| Delivery and recovery | 1,000 of 1,000 due eligible jobs delivered, exceeding the 99.9% target. p95 due-to-receipt latency was 48.766 seconds, below the 60-second limit. All 100 actual child-process kills recovered without a duplicate receipt. |
| Browser accessibility | Owner and recipient workflows completed by keyboard. Layouts passed at 320, 390 and 1,280 px. Axe reported zero serious or critical WCAG A/AA findings. Visible revoked content was cleared in 2.315 seconds against the five-second target, and an unavailable inbox response also cleared previously visible content. |
| Local engineering gates | The frontend build, Ruff, Python compilation, Python lock dependency and hash comparison, and Python and npm dependency audits passed. The dependency audits reported zero known vulnerabilities. |

The delivery timing test starts the real local scheduler with its one-second interval and queues 1,000 already-due manual P0 jobs. Its elapsed time covers the local queue and receipt commit. Quiet-hour and policy timing use separate controllable-clock tests. The crash test kills 50 child processes with receipt changes still inside a SQLite transaction and another 50 child processes after commit. The parent checks lease recovery and verifies exactly one receipt per source.

Reproduce the backend checks from `backend/` with the locked development environment.

```sh
.venv/bin/python -m pytest -q -s --cov=app --cov-branch --cov-report=term-missing --cov-fail-under=85
```

The existing browser job runs both Phase 4A and Phase 4B using Chromium and axe.

```sh
BROWSER_TOOLS=/path/to/installed/browser-tools node frontend/tests/browser.cjs
```

The approved participant gates remain unmeasured. They require at least 95% of participants to identify recipients, understand the information shared, stop sharing unaided, and understand the contact’s limited role. At least 90% must distinguish a warning from confirmed fraud and understand that revocation cannot recall an already seen warning. These gates require moderated testing with older adults, people with limited technical experience, and people who use assistive technology. Automated keyboard and axe checks cover the local browser flow only. Keep the pull request in draft pending participant validation.
