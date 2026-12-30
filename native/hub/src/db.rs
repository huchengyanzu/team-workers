use anyhow::{Context, Result, bail, ensure};
use chrono::{SecondsFormat, Utc};
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{path::Path, time::Duration};
use tw_protocol::token;

use crate::{Args, auth};

pub fn iso(t: chrono::DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, false)
}

pub fn now() -> String {
    iso(Utc::now())
}

/// SQLite serializes writes but cannot prevent two schedulers from dispatching the same job.
/// Keep this descriptor open for the lifetime of the Hub. A zero-byte sidecar can safely
/// survive crashes and restarts. Never unlink the file while another instance may use it.
pub fn lease(path: &Path) -> Result<std::fs::File> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mut name = match path.canonicalize() {
        Ok(absolute) => absolute.into_os_string(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => path.as_os_str().to_owned(),
        Err(e) => return Err(e.into()),
    };
    name.push(".hub.lock");
    if let Ok(m) = std::fs::symlink_metadata(&name) {
        ensure!(m.is_file(), "Hub lock must be a regular file");
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let lock = opts.open(name).context("cannot open Hub database lock")?;
    lock.try_lock()
        .context("cannot lock Hub database (another Hub may be running)")?;
    Ok(lock)
}

pub async fn connect(path: &Path) -> Result<SqlitePool> {
    // The DB contains the users' long-lived control tokens.
    #[cfg(unix)]
    if !path.exists() {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
    }
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .busy_timeout(Duration::from_secs(5))
        .journal_mode(SqliteJournalMode::Wal);
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await?;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::raw_sql(include_str!("schema.sql"))
        .execute(&mut *tx)
        .await?;
    for (table, column, definition) in [
        ("users", "email", "TEXT NOT NULL DEFAULT ''"),
        ("devices", "owner_id", "INTEGER NOT NULL DEFAULT 0"),
        ("tasks", "owner_id", "INTEGER NOT NULL DEFAULT 0"),
        ("tasks", "grant_id", "INTEGER NOT NULL DEFAULT 0"),
        ("temp_tokens", "permissions", "TEXT NOT NULL DEFAULT '[]'"),
    ] {
        let exists: i64 =
            sqlx::query_scalar("SELECT count(*) FROM pragma_table_info(?) WHERE name=?")
                .bind(table)
                .bind(column)
                .fetch_one(&mut *tx)
                .await?;
        if exists == 0 {
            sqlx::query(&format!(
                "ALTER TABLE {table} ADD COLUMN {column} {definition}"
            ))
            .execute(&mut *tx)
            .await?;
        }
    }
    sqlx::raw_sql(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email) WHERE email<>'';
        CREATE INDEX IF NOT EXISTS idx_devices_owner_name ON devices(owner_id,display_name);
        CREATE INDEX IF NOT EXISTS idx_tasks_owner_created ON tasks(owner_id,created_at);
        CREATE INDEX IF NOT EXISTS idx_tasks_device ON tasks(device_id);",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(pool)
}

pub async fn initialize(db: &SqlitePool, args: &Args) -> Result<()> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&mut *tx)
        .await?;
    if count == 0 {
        let legacy = sqlx::query(
            "SELECT key,value FROM settings WHERE key IN ('admin_user','admin_salt','admin_hash')",
        )
        .fetch_all(&mut *tx)
        .await?;
        let setting = |k: &str| {
            legacy
                .iter()
                .find(|r| r.get::<&str, _>(0) == k)
                .map(|r| r.get::<String, _>(1))
        };
        let name = setting("admin_user").unwrap_or_else(|| args.admin_user.clone());
        let (salt, digest) = match (setting("admin_salt"), setting("admin_hash")) {
            (Some(s), Some(d)) if !s.is_empty() && !d.is_empty() => (s, d),
            _ => {
                let pass = args
                    .reset_admin_pass
                    .as_ref()
                    .or(args.admin_pass.as_ref())
                    .filter(|s| !s.trim().is_empty());
                if pass.is_none()
                    && args
                        .control_token
                        .as_ref()
                        .is_none_or(|t| t.trim().is_empty())
                {
                    bail!("新数据库请先设置 ADMIN_PASSWORD 或 CONTROL_TOKEN");
                }
                auth::make_password(pass.cloned().unwrap_or_else(token)).await?
            }
        };
        let control = args
            .control_token
            .clone()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(token);
        let uid = sqlx::query(
            "INSERT INTO users(username,salt,password_hash,role,control_token,created_at)
            VALUES(?,?,?,'admin',?,?)",
        )
        .bind(&name)
        .bind(&salt)
        .bind(&digest)
        .bind(control)
        .bind(now())
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();
        for table in ["devices", "tasks"] {
            sqlx::query(&format!("UPDATE {table} SET owner_id=? WHERE owner_id=0"))
                .bind(uid)
                .execute(&mut *tx)
                .await?;
        }
        for (k, v) in [
            ("admin_user", &name),
            ("admin_salt", &salt),
            ("admin_hash", &digest),
        ] {
            sqlx::query("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)")
                .bind(k)
                .bind(v)
                .execute(&mut *tx)
                .await?;
        }
    }
    if let Some(email) = args.admin_email.as_ref().filter(|e| !e.is_empty()) {
        let email = email.trim().to_lowercase();
        ensure!(auth::valid_email(&email), "ADMIN_EMAIL 格式不正确");
        sqlx::query("UPDATE users SET username=?,email=? WHERE id=(SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1)")
            .bind(&email).bind(&email).execute(&mut *tx).await.context("管理员邮箱已被使用")?;
    }
    if let Some(reset) = &args.reset_admin_pass {
        ensure!(!reset.trim().is_empty(), "管理员密码不能为空");
        let (salt, digest) = auth::make_password(reset.clone()).await?;
        let n = sqlx::query("UPDATE users SET salt=?,password_hash=? WHERE role='admin'")
            .bind(&salt)
            .bind(&digest)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        ensure!(n > 0, "找不到管理员");
        sqlx::query("UPDATE settings SET value=CASE key WHEN 'admin_salt' THEN ? ELSE ? END WHERE key IN ('admin_salt','admin_hash')")
            .bind(salt).bind(digest).execute(&mut *tx).await?;
    } else {
        // A restarted Hub cannot infer whether a previously dispatched job ran.
        sqlx::query("UPDATE devices SET status='offline' WHERE status='online'")
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE tasks SET state='failed',error='connection lost; execution unknown',finished_at=?
                     WHERE state IN ('queued','dispatched')").bind(now()).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}
