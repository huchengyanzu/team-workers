-- Keep the column names and data formats compatible with the 0.9 Python Hub.

CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    control_token TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS email_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    purpose TEXT NOT NULL DEFAULT 'register',
    expires_at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_email_codes_email ON email_codes(email, purpose, used);
CREATE TABLE IF NOT EXISTS temp_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    allowed_device_ids TEXT NOT NULL,
    duration_seconds INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    last_used_at TEXT,
    ip_created TEXT NOT NULL DEFAULT '',
    permissions TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_temp_tokens_user ON temp_tokens(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_temp_tokens_expires ON temp_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_temp_tokens_user_active ON temp_tokens(user_id, revoked_at, expires_at);

CREATE TABLE IF NOT EXISTS assist_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code_hash TEXT NOT NULL UNIQUE,
    requester_id INTEGER NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    permissions TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_assist_requester ON assist_requests(requester_id, state);
CREATE TABLE IF NOT EXISTS device_grants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL,
    grantee_id INTEGER NOT NULL,
    device_ids TEXT NOT NULL,
    permissions TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ended_at TEXT,
    ended_by INTEGER
);
CREATE INDEX IF NOT EXISTS idx_grants_grantee ON device_grants(grantee_id, ended_at, expires_at);
CREATE INDEX IF NOT EXISTS idx_grants_owner ON device_grants(owner_id, ended_at, expires_at);

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT '',
    key_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'offline',
    info_json TEXT NOT NULL DEFAULT '{}',
    last_seen TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    owner_id INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    args_json TEXT NOT NULL,
    state TEXT NOT NULL,
    result_json TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    finished_at TEXT NOT NULL DEFAULT '',
    owner_id INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_tasks_created ON tasks(created_at);

CREATE TABLE IF NOT EXISTS workflow_runs (
  id TEXT PRIMARY KEY, owner INTEGER NOT NULL, request_key TEXT NOT NULL,
  state TEXT NOT NULL, updated REAL NOT NULL, payload TEXT NOT NULL,
  UNIQUE(owner,request_key)
);
CREATE INDEX IF NOT EXISTS workflow_recent ON workflow_runs(owner,updated);
CREATE TABLE IF NOT EXISTS workflow_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, owner INTEGER NOT NULL,
  stamp REAL NOT NULL, subject TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS event_owner ON workflow_events(owner,seq);

CREATE TABLE IF NOT EXISTS transfer_jobs(
            id TEXT PRIMARY KEY,owner INTEGER NOT NULL,state TEXT NOT NULL,updated REAL NOT NULL,
            request_key TEXT, pending INTEGER NOT NULL,payload TEXT NOT NULL);

CREATE INDEX IF NOT EXISTS transfer_owner ON transfer_jobs(owner,updated);

-- Keep scheduler polling proportional to active work, even with years of history.
CREATE INDEX IF NOT EXISTS tw_workflow_active ON workflow_runs(updated)
    WHERE state IN ('waiting','running','cancelling');
CREATE INDEX IF NOT EXISTS tw_transfer_pending ON transfer_jobs(pending)
    WHERE pending=1;
CREATE INDEX IF NOT EXISTS tw_transfer_active ON transfer_jobs(owner)
    WHERE state IN ('queued','running','paused');
CREATE INDEX IF NOT EXISTS tw_transfer_key ON transfer_jobs(owner,request_key)
    WHERE request_key IS NOT NULL;
