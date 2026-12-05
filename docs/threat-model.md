# Phase 1 local security boundary

Synthetic-only single-process prototype. Operator provisions a random 256-bit bearer token locally; token expires after 24 hours. Only SHA-256 token digests, random account IDs, expiry and current consent are stored in SQLite. No raw messages, assessments, external delivery or queues are persisted. Account deletion removes the active row; physical erasure from filesystem/backups is not guaranteed. No consent history is retained yet.

Authorization derives account identity exclusively from the bearer token. SQLite immediate transactions serialize consent changes and synchronous analysis; revocation prevents subsequent analysis, not responses already generated. There are no queued jobs or notification paths to test yet. Future workers must recheck consent before processing and delivery.

Body cap 64 KiB, per-chunk timeout 10 seconds, per-peer fixed window 60 requests/minute, bounded peer map. Single-process limits are not a production DDoS defense; proxy topology, global deadlines, concurrency limits and distributed quotas remain open. No forwarded IP trust. Validation errors are generic; response caching disabled. Do not enable request-body or authorization-header logging.

Local bearer credentials are not production identity management: no MFA, recovery, self-service enrollment or managed identity. Keep tokens in memory, never URLs or persistent browser storage. Restrict database file access, use a private directory, do not share or commit it. SQLite is not encrypted at rest. Production requires managed identity, TLS, PostgreSQL migrations and isolation review, audit/retention/deletion policy, security testing and provider approvals. No real communications or deployment authorized.

Rollback: revert the feature merge if later approved; local database is independent and may be removed only by its owner. No existing production data migration.
