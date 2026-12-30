//! Monthly UTC tables, scoped by immutable account ids before pagination.
use crate::{
    api::{Error, Query},
    auth::Actor,
    db::iso,
};
use chrono::{NaiveDate, TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
use std::collections::BTreeSet;
use tokio::sync::Mutex;

pub struct Audit {
    db: SqlitePool,
    ready: Mutex<BTreeSet<String>>,
}

fn month_ok(month: &str) -> bool {
    month.len() == 6 && month.bytes().all(|b| b.is_ascii_digit())
}
fn limit(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

impl Audit {
    pub fn new(db: SqlitePool) -> Self {
        Self {
            db,
            ready: Default::default(),
        }
    }
    async fn ensure(&self, month: &str) -> Result<(), Error> {
        if !month_ok(month) {
            return Err(Error::bad("month must be YYYYMM"));
        }
        let mut ready = self.ready.lock().await;
        if ready.contains(month) {
            return Ok(());
        }
        let table = format!("logs_{month}");
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(&format!("CREATE TABLE IF NOT EXISTS {table} (
            id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT NOT NULL,actor TEXT NOT NULL,ip TEXT NOT NULL,
            action TEXT NOT NULL,target TEXT NOT NULL DEFAULT '',detail TEXT NOT NULL DEFAULT '',
            result TEXT NOT NULL DEFAULT 'ok',actor_id INTEGER NOT NULL DEFAULT 0,target_owner_id INTEGER NOT NULL DEFAULT 0)"))
            .execute(&mut *tx).await?;
        for col in ["actor_id", "target_owner_id"] {
            let has: i64 =
                sqlx::query_scalar("SELECT count(*) FROM pragma_table_info(?) WHERE name=?")
                    .bind(&table)
                    .bind(col)
                    .fetch_one(&mut *tx)
                    .await?;
            if has == 0 {
                sqlx::query(&format!(
                    "ALTER TABLE {table} ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0"
                ))
                .execute(&mut *tx)
                .await?;
            }
        }
        sqlx::query(&format!(
            "CREATE INDEX IF NOT EXISTS idx_{table}_ts ON {table}(ts)"
        ))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        ready.insert(month.to_string());
        Ok(())
    }
    async fn record(
        &self,
        actor: (&str, i64, &str),
        action: &str,
        target: (&str, i64),
        detail: &str,
        result: &str,
    ) -> Result<(), Error> {
        let stamp = Utc::now();
        let month = stamp.format("%Y%m").to_string();
        self.ensure(&month).await?;
        sqlx::query(&format!("INSERT INTO logs_{month}(ts,actor,ip,action,target,detail,result,actor_id,target_owner_id)
            VALUES(?,?,?,?,?,?,?,?,?)")).bind(iso(stamp)).bind(limit(actor.0,128)).bind(limit(actor.2,64)).bind(action)
            .bind(limit(target.0,256)).bind(limit(detail,1000)).bind(result).bind(actor.1).bind(target.1).execute(&self.db).await?;
        Ok(())
    }
    pub async fn action(
        &self,
        a: &Actor,
        action: &str,
        target: &str,
        owner: i64,
        detail: &str,
        result: &str,
    ) -> Result<(), Error> {
        let detail = match &a.scope {
            Some(s) => format!("temp_token#{} {detail}", s.id),
            None => detail.to_string(),
        };
        self.record(
            (&a.name, a.id, &a.ip),
            action,
            (target, owner),
            detail.trim_end(),
            result,
        )
        .await
    }
    pub async fn anonymous(
        &self,
        action: &str,
        name: &str,
        ip: &str,
        result: &str,
    ) -> Result<(), Error> {
        self.record((name, 0, ip), action, ("", 0), "", result)
            .await
    }
    pub async fn device(
        &self,
        action: &str,
        device: &str,
        owner: i64,
        detail: &str,
    ) -> Result<(), Error> {
        self.record(
            (device, 0, "-"),
            action,
            (device, owner),
            detail,
            if action == "task_result_rejected" {
                "fail"
            } else {
                "ok"
            },
        )
        .await
    }
    async fn months(&self) -> Result<Vec<String>, Error> {
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'logs_*'",
        )
        .fetch_all(&self.db)
        .await?;
        Ok(tables
            .into_iter()
            .filter_map(|s| {
                s.strip_prefix("logs_")
                    .filter(|m| month_ok(m))
                    .map(str::to_owned)
            })
            .collect())
    }
    fn scope(a: &Actor) -> (i64, Option<String>) {
        let uid = if a.role == "admin" && a.scope.is_none() {
            0
        } else {
            a.id
        };
        (uid, a.scope.as_ref().map(|s| json!(s.devices).to_string()))
    }
    pub async fn actions(&self, a: &Actor) -> Result<BTreeSet<String>, Error> {
        let mut out = BTreeSet::new();
        let (uid, ids) = Self::scope(a);
        for m in self.months().await? {
            self.ensure(&m).await?;
            let actions:Vec<String>=sqlx::query_scalar(&format!(
                "SELECT DISTINCT action FROM logs_{m} WHERE (?1=0 OR actor_id=?1 OR target_owner_id=?1)
                 AND (?2 IS NULL OR target IN (SELECT value FROM json_each(?2)))"))
                .bind(uid).bind(&ids).fetch_all(&self.db).await?;
            out.extend(actions);
        }
        Ok(out)
    }
    pub async fn query(&self, a: &Actor, q: &Query, size: i64) -> Result<Value, Error> {
        let val = |k: &str| q.get(k).map(String::as_str).unwrap_or_default();
        let page = val("page")
            .parse::<i64>()
            .unwrap_or(1)
            .clamp(1, i64::MAX / size);
        let (uid, ids) = Self::scope(a);
        let mut begin = String::new();
        let mut end = String::new();
        let months = if !val("day").is_empty() {
            let bad = || Error::bad("day must be YYYY-MM-DD");
            let date = NaiveDate::parse_from_str(val("day"), "%Y-%m-%d").map_err(|_| bad())?;
            let start = date.and_hms_opt(0, 0, 0).ok_or_else(bad)?.and_utc() - TimeDelta::hours(8);
            begin = iso(start);
            end = iso(start + TimeDelta::days(1));
            vec![
                start.format("%Y%m").to_string(),
                date.format("%Y%m").to_string(),
            ]
        } else if val("month").is_empty() {
            vec![Utc::now().format("%Y%m").to_string()]
        } else if month_ok(val("month")) {
            vec![val("month").to_owned()]
        } else {
            return Err(Error::bad("month must be YYYYMM"));
        };
        let mut selects = Vec::new();
        for m in self
            .months()
            .await?
            .into_iter()
            .filter(|m| months.contains(m))
        {
            self.ensure(&m).await?;
            selects.push(format!("SELECT id,ts,actor,ip,action,target,detail,result,actor_id,target_owner_id FROM logs_{m}"));
        }
        if selects.is_empty() {
            return Ok(json!({"rows":[],"total":0,"page":page,"pages":1}));
        }
        let filter = format!(
            "FROM ({}) WHERE (?1=0 OR actor_id=?1 OR target_owner_id=?1)
            AND (?2 IS NULL OR target IN (SELECT value FROM json_each(?2)))
            AND (?3='' OR ts>=?3 AND ts<?4) AND (?5='' OR actor LIKE '%'||?5||'%')
            AND (?6='' OR action=?6) AND (?7='' OR result=?7)",
            selects.join(" UNION ALL ")
        );
        let result = if val("result") == "success" {
            "ok"
        } else {
            val("result")
        };
        let mut tx = self.db.begin().await?;
        let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) {filter}"))
            .bind(uid)
            .bind(&ids)
            .bind(&begin)
            .bind(&end)
            .bind(val("actor"))
            .bind(val("action"))
            .bind(result)
            .fetch_one(&mut *tx)
            .await?;
        let rows=sqlx::query(&format!("SELECT ts,actor,ip,action,target,detail,result {filter} ORDER BY ts DESC,id DESC LIMIT ?8 OFFSET ?9"))
            .bind(uid).bind(ids).bind(begin).bind(end).bind(val("actor")).bind(val("action")).bind(result)
            .bind(size).bind((page-1)*size).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        let rows: Vec<_> = rows
            .iter()
            .map(|r| {
                json!({"ts":r.get::<&str,_>(0),"actor":r.get::<&str,_>(1),
            "ip":r.get::<&str,_>(2),"action":r.get::<&str,_>(3),"target":r.get::<&str,_>(4),
            "detail":r.get::<&str,_>(5),"result":r.get::<&str,_>(6)})
            })
            .collect();
        Ok(json!({"rows":rows,"total":total,"page":page,"pages":((total+size-1)/size).max(1)}))
    }
}
