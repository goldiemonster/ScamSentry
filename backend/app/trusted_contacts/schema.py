"""Synthetic sharing state. Foreign keys remove derived records with their source."""
SCHEMA = (
    """CREATE TABLE IF NOT EXISTS contact_sharing (
        owner TEXT PRIMARY KEY REFERENCES contact_security(account) ON DELETE CASCADE,
        state TEXT NOT NULL CHECK(state IN ('enabled','suspended')),
        generation INTEGER NOT NULL, updated REAL NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS contact_relationships (
        id TEXT PRIMARY KEY,
        owner TEXT NOT NULL REFERENCES contact_security(account) ON DELETE CASCADE,
        recipient TEXT NOT NULL REFERENCES contact_security(account) ON DELETE CASCADE,
        state TEXT NOT NULL CHECK(state IN ('invited','redeemed','accepted','active','ended')),
        generation INTEGER NOT NULL, owner_security INTEGER NOT NULL, recipient_security INTEGER NOT NULL,
        token_hash TEXT UNIQUE, phrase_hash TEXT, invite_expires REAL, automatic_after REAL,
        timezone TEXT NOT NULL DEFAULT 'UTC',
        UNIQUE(owner,recipient), CHECK(owner<>recipient))""",
    """CREATE INDEX IF NOT EXISTS contact_relationships_recipient ON contact_relationships(recipient,state)""",
    """CREATE TABLE IF NOT EXISTS contact_previews (
        owner TEXT PRIMARY KEY REFERENCES contact_security(account) ON DELETE CASCADE,
        relationship TEXT NOT NULL REFERENCES contact_relationships(id) ON DELETE CASCADE,
        source TEXT NOT NULL REFERENCES alert_events(id) ON DELETE CASCADE,
        expires REAL NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS contact_jobs (
        id TEXT PRIMARY KEY,
        source_alert_id TEXT NOT NULL REFERENCES alert_events(id) ON DELETE CASCADE,
        relationship_id TEXT NOT NULL REFERENCES contact_relationships(id) ON DELETE CASCADE,
        relationship_generation INTEGER NOT NULL, sharing_generation INTEGER NOT NULL,
        mode TEXT NOT NULL CHECK(mode IN ('manual','automatic')),
        status TEXT NOT NULL CHECK(status IN ('pending','leased','delivered','cancelled','failed')),
        due REAL NOT NULL, expires REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
        lease TEXT, lease_until REAL,
        UNIQUE(source_alert_id,relationship_id))""",
    """CREATE INDEX IF NOT EXISTS contact_jobs_due ON contact_jobs(status,due,lease_until)""",
    """CREATE INDEX IF NOT EXISTS contact_jobs_relationship ON contact_jobs(relationship_id,status)""",
    """CREATE TABLE IF NOT EXISTS contact_receipts (
        notification TEXT PRIMARY KEY REFERENCES contact_jobs(id) ON DELETE CASCADE,
        delivered REAL NOT NULL, acknowledged INTEGER NOT NULL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS contact_auto_groups (
        recipient TEXT NOT NULL REFERENCES contact_security(account) ON DELETE CASCADE,
        bucket INTEGER NOT NULL, admitted REAL NOT NULL,
        PRIMARY KEY(recipient,bucket))""",
    """CREATE TABLE IF NOT EXISTS contact_auto_deliveries (
        id INTEGER PRIMARY KEY,
        recipient TEXT NOT NULL REFERENCES contact_security(account) ON DELETE CASCADE,
        delivered REAL NOT NULL)""",
    """CREATE INDEX IF NOT EXISTS contact_auto_deliveries_recipient ON contact_auto_deliveries(recipient,delivered)""",
    """CREATE TABLE IF NOT EXISTS contact_audit (
        id INTEGER PRIMARY KEY, owner TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        event TEXT NOT NULL, recorded REAL NOT NULL)""",
    """CREATE INDEX IF NOT EXISTS contact_audit_owner ON contact_audit(owner,id)""",
)
