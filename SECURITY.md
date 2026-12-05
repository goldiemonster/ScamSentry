# Security policy

ScamSentry is a synthetic-only local prototype, not a production protection service.
Do not enter private communications, credentials, personal identifiers or real OAuth tokens.
Do not expose the development server publicly.

Report suspected vulnerabilities privately to the repository owner (use GitHub private vulnerability reporting if enabled). Do not post message contents, credentials, exploit payloads containing real data or personal information in public issues. If private reporting is unavailable, request a private reporting channel without disclosing sensitive details.

Phase 1 adds local token authentication, account-scoped authorization, versioned consent and bounded request handling. Production identity, database isolation, retention, independent security testing and provider approval remain required before real-data processing or deployment. See docs/threat-model.md.
