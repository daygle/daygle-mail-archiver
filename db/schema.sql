-- ============================================
-- Daygle Mail Archiver - Database Schema
-- ============================================

-- ----------------------------
-- emails
-- ----------------------------
CREATE TABLE IF NOT EXISTS emails (
    id SERIAL PRIMARY KEY,

    -- Source
    source TEXT NOT NULL,
    folder TEXT NOT NULL,
    uid INTEGER NOT NULL,

    -- Metadata
    subject TEXT,
    sender TEXT,
    recipients TEXT,
    date TEXT,
    date_parsed TIMESTAMPTZ,
    message_id TEXT,

    -- Raw email storage
    raw_email BYTEA,
    signature TEXT,
    compressed BOOLEAN NOT NULL DEFAULT TRUE,

    -- Quarantine flag (moves raw emails into a quarantine table when necessary)
    quarantined BOOLEAN NOT NULL DEFAULT FALSE,

    -- Virus scanning results
    virus_scanned BOOLEAN NOT NULL DEFAULT FALSE,
    virus_detected BOOLEAN NOT NULL DEFAULT FALSE,
    virus_name TEXT,
    scan_timestamp TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (source, folder, uid)
);

-- Full-text search index
CREATE INDEX IF NOT EXISTS emails_fts_idx
ON emails
USING GIN (
    to_tsvector(
        'simple',
        coalesce(subject, '') || ' ' ||
        coalesce(sender, '') || ' ' ||
        coalesce(recipients, '')
    )
);

-- Index for date range queries and filtering
CREATE INDEX IF NOT EXISTS emails_created_at_idx ON emails(created_at DESC);
CREATE INDEX IF NOT EXISTS emails_sender_idx ON emails(sender);
CREATE INDEX IF NOT EXISTS emails_virus_detected_idx ON emails(virus_detected) WHERE virus_detected = TRUE;

-- Finds an archived message without a server copy when it is fetched again
CREATE INDEX IF NOT EXISTS emails_no_server_copy_idx ON emails(source, folder, signature) WHERE uid < 0;

-- ----------------------------
-- fetch_accounts
-- Supports multiple email fetch methods: IMAP, Gmail API, O365 API
-- ----------------------------
CREATE TABLE IF NOT EXISTS fetch_accounts (
    id SERIAL PRIMARY KEY,

    name TEXT NOT NULL UNIQUE,
    account_type TEXT NOT NULL DEFAULT 'imap',

    -- IMAP-specific fields
    host TEXT,
    port INTEGER DEFAULT 993,
    username TEXT,
    password_encrypted TEXT,
    use_ssl BOOLEAN DEFAULT TRUE,
    require_starttls BOOLEAN DEFAULT FALSE,

    -- OAuth2 fields (for Gmail/O365)
    oauth_client_id TEXT,
    oauth_client_secret TEXT, -- Encrypted at rest; legacy plaintext is still read
    oauth_refresh_token TEXT,
    oauth_access_token TEXT,
    oauth_token_expiry TIMESTAMPTZ,

    -- Common fields
    poll_interval_seconds INTEGER NOT NULL DEFAULT 300,
    delete_after_processing BOOLEAN NOT NULL DEFAULT FALSE,
    expunge_deleted BOOLEAN NOT NULL DEFAULT FALSE, -- IMAP only: permanently expunge deleted messages
    enabled BOOLEAN NOT NULL DEFAULT TRUE,

    last_heartbeat TIMESTAMPTZ,
    last_success TIMESTAMPTZ,
    last_error TEXT,
    
    CHECK (account_type IN ('imap', 'gmail', 'o365'))
);

-- Index on enabled accounts for worker queries
CREATE INDEX IF NOT EXISTS fetch_accounts_enabled_idx ON fetch_accounts(enabled) WHERE enabled = TRUE;

-- ----------------------------
-- fetch_state
-- Tracks last UID/token per folder per account. mailbox_key identifies the IMAP
-- mailbox and folder numbering (UIDVALIDITY) that last_uid belongs to.
-- ----------------------------
CREATE TABLE IF NOT EXISTS fetch_state (
    account_id INTEGER NOT NULL REFERENCES fetch_accounts(id) ON DELETE CASCADE,
    folder TEXT NOT NULL,
    last_uid INTEGER NOT NULL DEFAULT 0,
    last_sync_token TEXT, -- For Gmail/O365 sync tokens
    mailbox_key TEXT,

    PRIMARY KEY (account_id, folder)
);

ALTER TABLE fetch_state ADD COLUMN IF NOT EXISTS mailbox_key TEXT;

-- ----------------------------
-- email_uid_aliases
-- Maps Gmail/O365 provider message ids to their synthetic INTEGER uid. The
-- primary hash (`stable_uid`) can collide once an archive grows large; without
-- this table two distinct messages could share (source, folder, uid) and the
-- emails table's ON CONFLICT upsert would silently overwrite one of them. Every
-- provider message claims its uid here so the mapping is stable across runs.
-- ----------------------------
CREATE TABLE IF NOT EXISTS email_uid_aliases (
    source TEXT NOT NULL,
    folder TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    uid INTEGER NOT NULL,
    PRIMARY KEY (source, folder, provider_id),
    UNIQUE (source, folder, uid)
);

-- ----------------------------
-- users
-- ----------------------------
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL DEFAULT '',
    first_name TEXT,
    last_name TEXT,
    email TEXT,
    page_size INTEGER NOT NULL DEFAULT 50,
    date_format TEXT NOT NULL DEFAULT '%d %b %Y',
    time_format TEXT NOT NULL DEFAULT '%H:%M',
    timezone TEXT NOT NULL DEFAULT 'UTC',
    theme_preference TEXT NOT NULL DEFAULT 'system',
    email_notifications BOOLEAN NOT NULL DEFAULT TRUE,
    language TEXT NOT NULL DEFAULT 'en',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_login TIMESTAMPTZ,
    last_login_ip TEXT,
    last_seen TIMESTAMPTZ,
    avatar_color TEXT NOT NULL DEFAULT '#007bff',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    password_reset_token TEXT,
    password_reset_expires TIMESTAMPTZ,
    session_version INTEGER NOT NULL DEFAULT 0
);

-- Index on email for lookups
CREATE INDEX IF NOT EXISTS users_email_idx ON users(email);

-- Default administrator user will be created during initial setup wizard

-- ----------------------------
-- permissions
-- ----------------------------
CREATE TABLE IF NOT EXISTS permissions (
    id SERIAL PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    description TEXT,
    category TEXT NOT NULL DEFAULT 'general', -- 'general', 'emails', 'system', 'reports', etc.
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ----------------------------
-- roles
-- ----------------------------
CREATE TABLE IF NOT EXISTS roles (
    id SERIAL PRIMARY KEY,
    -- machine-friendly slug used for role lookups (e.g. 'manager', 'auditor', 'support_team')
    name TEXT UNIQUE NOT NULL,

    -- human-friendly display label for UI (e.g. 'Manager', 'Auditor')
    display_name TEXT,
    description TEXT,
    is_system_role BOOLEAN NOT NULL DEFAULT FALSE, -- System roles cannot be deleted
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ----------------------------
-- role_permissions
-- ----------------------------
CREATE TABLE IF NOT EXISTS role_permissions (
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

-- ----------------------------
-- user_roles
-- ----------------------------
CREATE TABLE IF NOT EXISTS user_roles (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    assigned_by INTEGER REFERENCES users(id) ON DELETE SET NULL, -- Who assigned this role
    PRIMARY KEY (user_id, role_id)
);

-- Existing deployments: without ON DELETE SET NULL, a user who ever assigned a
-- role to someone else cannot be deleted.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'user_roles'::regclass
          AND conname = 'user_roles_assigned_by_fkey'
          AND confdeltype <> 'n'
    ) THEN
        ALTER TABLE user_roles
            DROP CONSTRAINT user_roles_assigned_by_fkey,
            ADD CONSTRAINT user_roles_assigned_by_fkey
                FOREIGN KEY (assigned_by) REFERENCES users(id) ON DELETE SET NULL;
    END IF;
END $$;

-- ----------------------------
-- settings
-- ----------------------------
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Insert default settings
INSERT INTO settings (key, value) VALUES ('page_size', '50') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('date_format', '%d %b %Y') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('time_format', '%H:%M') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('timezone', 'UTC') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('default_theme', 'system') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('enable_purge', 'false') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('retention_value', '1') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('retention_unit', 'years') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('retention_delete_from_mail_server', 'false') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('setup_complete', 'false') ON CONFLICT (key) DO NOTHING;
-- ClamAV settings
INSERT INTO settings (key, value) VALUES ('clamav_enabled', 'true') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('clamav_host', 'clamav') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('clamav_port', '3310') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('clamav_action', 'quarantine') ON CONFLICT (key) DO NOTHING;
-- SMTP settings for email alerts
INSERT INTO settings (key, value) VALUES ('smtp_enabled', 'false') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('smtp_host', '') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('smtp_port', '587') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('smtp_username', '') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('smtp_password', '') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('smtp_use_tls', 'true') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('smtp_from_email', '') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('smtp_from_name', 'Daygle Mail Archiver') ON CONFLICT (key) DO NOTHING;

-- ClamAV quarantine settings
INSERT INTO settings (key, value) VALUES ('clamav_quarantine_in_db', 'true') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('clamav_quarantine_retention_days', '90') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('clamav_max_file_size', '10485760') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('clamav_failure_grace_seconds', '300') ON CONFLICT (key) DO NOTHING;
INSERT INTO settings (key, value) VALUES ('clamav_quarantine_encrypt', 'false') ON CONFLICT (key) DO NOTHING;
-- Tracks whether ClamAV was last seen as available or unavailable so alerts fire only on state transitions
INSERT INTO settings (key, value) VALUES ('clamav_status', 'unknown') ON CONFLICT (key) DO NOTHING;

-- User session settings
INSERT INTO settings (key, value) VALUES ('auto_logout_minutes', '60') ON CONFLICT (key) DO NOTHING;

-- Automatic system log cleanup (0 keeps logs forever; opt-in)
INSERT INTO settings (key, value) VALUES ('log_retention_days', '0') ON CONFLICT (key) DO NOTHING;

-- Quarantined emails table - stores raw bytes for messages quarantined by ClamAV
CREATE TABLE IF NOT EXISTS quarantined_emails (
    id SERIAL PRIMARY KEY,
    original_source TEXT NOT NULL,
    original_folder TEXT NOT NULL,
    original_uid INTEGER,
    subject TEXT,
    sender TEXT,
    recipients TEXT,
    date TEXT,
    date_parsed TIMESTAMPTZ,
    message_id TEXT,
    raw_email BYTEA,
    signature TEXT,
    compressed BOOLEAN NOT NULL DEFAULT TRUE,
    virus_name TEXT,
    -- Scan metadata carried through quarantine so restored emails keep honest flags
    virus_scanned BOOLEAN,
    virus_detected BOOLEAN,
    scan_timestamp TIMESTAMPTZ,
    reason TEXT,
    quarantined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    quarantined_by TEXT
);

-- Add scan metadata columns to quarantined_emails (migration for existing deployments)
ALTER TABLE quarantined_emails
    ADD COLUMN IF NOT EXISTS virus_scanned BOOLEAN,
    ADD COLUMN IF NOT EXISTS virus_detected BOOLEAN,
    ADD COLUMN IF NOT EXISTS scan_timestamp TIMESTAMPTZ;

-- Preserve original created_at so restored emails retain their original timestamp
ALTER TABLE quarantined_emails
    ADD COLUMN IF NOT EXISTS original_created_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS quarantined_emails_quarantined_at_idx ON quarantined_emails(quarantined_at DESC);

-- Add the nullable link before duplicate cleanup references it. This ordering is
-- required on fresh installs as well as upgrades from older schemas.
ALTER TABLE emails
    ADD COLUMN IF NOT EXISTS quarantine_id INTEGER REFERENCES quarantined_emails(id) ON DELETE SET NULL;

-- Lets ON DELETE SET NULL find the referencing row without scanning every email
CREATE INDEX IF NOT EXISTS emails_quarantine_id_idx ON emails(quarantine_id) WHERE quarantine_id IS NOT NULL;

-- A message may only have one quarantine record for its source/folder/UID.
-- Keep the oldest record when upgrading databases that accumulated duplicates
-- before this index existed; NULL UIDs remain exempt because they cannot identify
-- a mail-server message reliably (and legacy manual rows may not have one).
UPDATE emails e
SET quarantine_id = retained.retained_id
FROM quarantined_emails duplicate
JOIN (
    SELECT original_source, original_folder, original_uid, MIN(id) AS retained_id
    FROM quarantined_emails
    WHERE original_uid IS NOT NULL
    GROUP BY original_source, original_folder, original_uid
) retained
  ON retained.original_source = duplicate.original_source
 AND retained.original_folder = duplicate.original_folder
 AND retained.original_uid = duplicate.original_uid
WHERE e.quarantine_id = duplicate.id;

DELETE FROM quarantined_emails q
USING (
    SELECT original_source, original_folder, original_uid, MIN(id) AS retained_id
    FROM quarantined_emails
    WHERE original_uid IS NOT NULL
    GROUP BY original_source, original_folder, original_uid
) duplicate
WHERE q.original_source = duplicate.original_source
  AND q.original_folder = duplicate.original_folder
  AND q.original_uid = duplicate.original_uid
  AND q.id > duplicate.retained_id;

CREATE UNIQUE INDEX IF NOT EXISTS quarantined_emails_source_folder_uid_idx
    ON quarantined_emails(original_source, original_folder, original_uid)
    WHERE original_uid IS NOT NULL;

-- Add date_parsed column for chronological sorting of emails by their RFC822 date header
-- (migration for existing deployments; new installations already have this in CREATE TABLE above)
ALTER TABLE emails
    ADD COLUMN IF NOT EXISTS date_parsed TIMESTAMPTZ;
ALTER TABLE quarantined_emails
    ADD COLUMN IF NOT EXISTS date_parsed TIMESTAMPTZ;

-- Indexes on date_parsed (placed after ALTER TABLE to ensure the column exists in existing deployments)
CREATE INDEX IF NOT EXISTS emails_date_parsed_idx ON emails(date_parsed DESC);
CREATE INDEX IF NOT EXISTS quarantined_emails_date_parsed_idx ON quarantined_emails(date_parsed DESC);

-- Add last_seen column to users table for online/offline tracking
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS last_seen TIMESTAMPTZ;

-- Add avatar_color column to users table for user avatar customization
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS avatar_color TEXT NOT NULL DEFAULT '#007bff';

-- Monotonic counter bumped on password changes/resets to revoke older sessions
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 0;

-- ----------------------------
-- logs
-- ----------------------------
CREATE TABLE IF NOT EXISTS logs (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    level TEXT NOT NULL DEFAULT 'info',
    source TEXT,
    message TEXT NOT NULL,
    details TEXT
);

-- Indexes for logs queries (filtering by level and ordering by timestamp)
CREATE INDEX IF NOT EXISTS logs_timestamp_idx ON logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS logs_level_timestamp_idx ON logs(level, timestamp DESC);
CREATE INDEX IF NOT EXISTS logs_source_timestamp_idx ON logs(source, timestamp DESC);

-- ----------------------------
-- deletion_stats
-- Tracks email deletions for dashboard analytics
-- ----------------------------
CREATE TABLE IF NOT EXISTS deletion_stats (
    id SERIAL PRIMARY KEY,
    deletion_date DATE NOT NULL DEFAULT CURRENT_DATE,
    deletion_type TEXT NOT NULL, -- 'manual' or 'retention'
    count INTEGER NOT NULL DEFAULT 0,
    deleted_from_mail_server BOOLEAN NOT NULL DEFAULT FALSE,
    
    UNIQUE (deletion_date, deletion_type, deleted_from_mail_server)
);

-- ----------------------------
-- dashboard_preferences
-- Stores user dashboard widget layout preferences
-- ----------------------------
CREATE TABLE IF NOT EXISTS dashboard_preferences (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    widget_id TEXT NOT NULL,
    x_position INTEGER NOT NULL,
    y_position INTEGER NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    is_visible BOOLEAN NOT NULL DEFAULT TRUE,
    
    UNIQUE (user_id, widget_id)
);

-- ----------------------------
-- user_widget_settings
-- Stores user widget configuration settings (e.g., days range for charts)
-- ----------------------------
CREATE TABLE IF NOT EXISTS user_widget_settings (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    settings JSONB NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ----------------------------
-- user_table_prefs
-- Per-user table column visibility (which columns are hidden on which page)
-- ----------------------------
CREATE TABLE IF NOT EXISTS user_table_prefs (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    hidden_columns JSONB NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ----------------------------
-- alerts
-- System alerts and notifications
-- ----------------------------
CREATE TABLE IF NOT EXISTS alerts (
    id SERIAL PRIMARY KEY,
    alert_type TEXT NOT NULL, -- 'error', 'warning', 'info', 'success'
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    details TEXT,
    acknowledged BOOLEAN NOT NULL DEFAULT FALSE,
    email_sent BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    acknowledged_at TIMESTAMPTZ,
    acknowledged_by INTEGER REFERENCES users(id) ON DELETE SET NULL
);

-- Index for filtering by type and status
CREATE INDEX IF NOT EXISTS alerts_type_idx ON alerts(alert_type);
CREATE INDEX IF NOT EXISTS alerts_acknowledged_idx ON alerts(acknowledged);
CREATE INDEX IF NOT EXISTS alerts_created_at_idx ON alerts(created_at DESC);

-- ----------------------------
-- alert_triggers
-- Defines available alert triggers that can be enabled/disabled
-- ----------------------------
CREATE TABLE IF NOT EXISTS alert_triggers (
    id SERIAL PRIMARY KEY,
    trigger_key TEXT UNIQUE NOT NULL, -- Unique identifier like 'virus_detected', 'clamav_error'
    name TEXT NOT NULL, -- Human-readable name like 'Virus Detected'
    description TEXT, -- Description of what this alert is for
    alert_type TEXT NOT NULL DEFAULT 'warning', -- Default severity: 'error', 'warning', 'info', 'success'
    enabled BOOLEAN NOT NULL DEFAULT TRUE, -- Whether this trigger is enabled globally
    CHECK (alert_type IN ('error', 'warning', 'info', 'success')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Normalize invalid legacy severities before adding the constraint. The original
-- caller-provided severity is not recoverable, so use the safest generic value.
UPDATE alert_triggers
SET alert_type = 'warning'
WHERE alert_type NOT IN ('error', 'warning', 'info', 'success');

-- Guard existing deployments as well as new installations against invalid severities.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'alert_triggers'::regclass
          AND conname = 'alert_triggers_alert_type_check'
    ) THEN
        ALTER TABLE alert_triggers
            ADD CONSTRAINT alert_triggers_alert_type_check
            CHECK (alert_type IN ('error', 'warning', 'info', 'success'));
    END IF;
END $$;

-- Index for quick lookups
CREATE INDEX IF NOT EXISTS alert_triggers_enabled_idx ON alert_triggers(enabled);

-- Insert default alert triggers
INSERT INTO alert_triggers (trigger_key, name, description, alert_type, enabled) VALUES
    ('virus_detected', 'Virus Detected', 'Alert when a virus is detected in an email', 'error', TRUE),
    ('clamav_error', 'ClamAV Error', 'Alert when ClamAV service encounters an error', 'error', TRUE),
    ('clamav_unavailable', 'ClamAV Unavailable', 'Alert when ClamAV service is unavailable', 'warning', TRUE),
    ('clamav_config_error', 'ClamAV Configuration Error', 'Alert when ClamAV configuration cannot be loaded', 'error', TRUE),
    ('low_disk_space', 'Low Disk Space', 'Alert when disk space is running low', 'warning', TRUE),
    ('account_sync_error', 'Account Sync Error', 'Alert when email account synchronization fails', 'error', TRUE),
    ('email_quarantined', 'Email Quarantined', 'Alert when an email is manually quarantined by a user', 'warning', TRUE),
    ('quarantine_restored', 'Quarantine Restored', 'Alert when a quarantined email is restored by a user', 'warning', TRUE),
    ('clamav_recovered', 'ClamAV Recovered', 'Alert when ClamAV service becomes available again after being unavailable', 'info', TRUE)
ON CONFLICT (trigger_key) DO UPDATE SET
    name = EXCLUDED.name,
    description = EXCLUDED.description;
-- NOTE: alert_type and enabled are intentionally NOT overwritten on conflict so
-- re-applying the schema preserves administrator customisations.

-- Remove triggers from earlier versions that nothing ever raised. Alerts do not
-- reference this table, so existing alerts are kept.
DELETE FROM alert_triggers
WHERE trigger_key IN (
    'worker_error', 'smtp_error', 'email_processed', 'backup_completed', 'system_startup', 'maintenance_mode'
);

-- ----------------------------
-- Indexes from earlier versions that duplicated a primary key or unique constraint
-- ----------------------------
DROP INDEX IF EXISTS
    emails_source_idx,
    dashboard_preferences_user_idx,
    user_widget_settings_user_idx,
    user_table_prefs_user_idx,
    alert_triggers_key_idx;

-- ----------------------------
-- Default Permissions
-- ----------------------------
INSERT INTO permissions (name, description, category) VALUES
    -- Dashboard & Overview
    ('view_dashboard', 'View dashboard and system overview', 'general'),
    
    -- Email Management
    ('view_emails', 'View and search emails', 'emails'),
    ('delete_emails', 'Delete emails from archive', 'emails'),
    ('export_emails', 'Export emails to external formats', 'emails'),
    ('import_emails', 'Import emails from EML/MBOX', 'emails'),
    ('scan_emails', 'Run ClamAV scans on archived emails', 'emails'),
    
    -- Quarantine Management
    ('view_quarantine', 'View quarantined emails', 'emails'),
    ('manage_quarantine', 'Restore or permanently delete quarantined emails', 'emails'),
    ('restore_quarantine', 'Restore quarantined emails to the archive', 'emails'),
    ('delete_quarantine', 'Permanently delete quarantined emails', 'emails'),
    
    -- Reports & Analytics
    ('view_reports', 'View system reports and analytics', 'reports'),
    ('export_reports', 'Export reports to external formats', 'reports'),
    ('view_security_reports', 'View security and access audit reports', 'reports'),
    
    -- Account Management
    ('view_fetch_accounts', 'View email fetch account configurations', 'system'),
    ('manage_fetch_accounts', 'Create, edit, and delete email fetch accounts', 'system'),
    
    -- System Monitoring
    ('view_worker_status', 'View background worker status and logs', 'system'),
    ('view_logs', 'View system logs and audit trail', 'system'),
    
    -- Alert Management
    ('view_alerts', 'View system alerts and notifications', 'system'),
    ('manage_alerts', 'Configure alert rules and notifications', 'system'),
    
    -- User Management
    ('view_users', 'View user accounts and their roles', 'administration'),
    ('manage_users', 'Create, edit, and delete user accounts', 'administration'),
    ('manage_roles', 'Create and manage custom roles and permissions', 'administration'),
    
    -- System Settings
    ('view_global_settings', 'View global system settings', 'administration'),
    ('manage_global_settings', 'Modify global system settings', 'administration'),
    
    -- Personal Settings
    ('manage_own_profile', 'Manage own user profile and preferences', 'general')
ON CONFLICT (name) DO NOTHING;

-- ----------------------------
-- Default Roles
-- ----------------------------
INSERT INTO roles (name, display_name, description, is_system_role) VALUES
    ('administrator', 'Administrator', 'Full system access with all permissions', TRUE),
    ('read_only', 'Read Only', 'Read-only access to view emails and reports', TRUE),
    ('email_manager', 'Email Manager', 'Can manage emails, quarantine, and basic reports', TRUE),
    ('auditor', 'Auditor', 'Can view reports, logs, and system status', TRUE),
    ('user_manager', 'User Manager', 'Can manage user accounts and roles', TRUE)
ON CONFLICT (name) DO NOTHING;

-- ----------------------------
-- Default Role-Permission Assignments
-- ----------------------------
-- Administrator gets all permissions
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r, permissions p
WHERE r.name = 'administrator'
ON CONFLICT DO NOTHING;

-- Read-only role permissions
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r, permissions p
WHERE r.name = 'read_only' AND p.name IN (
    'view_dashboard', 'view_emails', 'view_quarantine', 'view_reports', 
    'view_alerts', 'manage_own_profile'
)
ON CONFLICT DO NOTHING;

-- Email manager permissions
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r, permissions p
WHERE r.name = 'email_manager' AND p.name IN (
    'view_dashboard', 'view_emails', 'delete_emails', 'export_emails', 'import_emails', 'scan_emails',
    'view_quarantine', 'manage_quarantine', 'restore_quarantine', 'delete_quarantine', 'view_reports', 'export_reports',
    'view_fetch_accounts', 'manage_fetch_accounts', 'view_worker_status', 'view_alerts', 'manage_own_profile'
)
ON CONFLICT DO NOTHING;

-- Auditor permissions
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r, permissions p
WHERE r.name = 'auditor' AND p.name IN (
    'view_dashboard', 'view_emails', 'view_quarantine', 'view_reports', 'export_reports', 'view_security_reports',
    'view_worker_status', 'view_logs', 'view_alerts', 'manage_own_profile'
)
ON CONFLICT DO NOTHING;

-- User manager permissions
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r, permissions p
WHERE r.name = 'user_manager' AND p.name IN (
    'view_dashboard', 'view_users', 'manage_users', 'manage_roles', 'manage_own_profile'
)
ON CONFLICT DO NOTHING;
