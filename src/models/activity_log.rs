use std::net::IpAddr;

use rocket::serde::json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// 對應 `user_activity_logs` 的一筆新紀錄；`id` 與 `created_at` 由資料庫產生。
pub struct NewActivityLog<'a> {
    pub user_id: Option<Uuid>,
    pub action: &'a str,
    /// `success` 或 `failed`（資料表的 CHECK 約束）。
    pub status: &'a str,
    pub target_type: Option<&'a str>,
    pub target_id: Option<&'a str>,
    pub ip_address: Option<IpAddr>,
    pub user_agent: Option<&'a str>,
    pub request_id: Option<&'a str>,
    pub metadata: Option<&'a Value>,
}

impl NewActivityLog<'_> {
    pub async fn insert(&self, pool: &PgPool) -> sqlx::Result<()> {
        sqlx::query(
            "INSERT INTO user_activity_logs
                (user_id, action, status, target_type, target_id,
                 ip_address, user_agent, request_id, metadata)
             VALUES ($1, $2, $3, $4, $5, $6::inet, $7, $8, $9::jsonb)",
        )
        .bind(self.user_id)
        .bind(self.action)
        .bind(self.status)
        .bind(self.target_type)
        .bind(self.target_id)
        .bind(self.ip_address.map(|ip| ip.to_string()))
        .bind(self.user_agent)
        .bind(self.request_id)
        .bind(self.metadata.map(Value::to_string))
        .execute(pool)
        .await?;
        Ok(())
    }
}

/// 建立本月與未來 3 個月的分割區（以 UTC 月份為界，名稱如 `user_activity_logs_2026_12`）。
///
/// 可重複執行；advisory lock 避免多個伺服器同時建立。
/// 若 DEFAULT 分割區已有某月份的資料，該月份會建立失敗並回傳錯誤。
pub async fn ensure_partitions(pool: &PgPool) -> sqlx::Result<()> {
    sqlx::query(
        r#"
DO $$
DECLARE
    month_start date;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('user_activity_logs_partitions'));
    FOR i IN 0..3 LOOP
        month_start := date_trunc('month', now() AT TIME ZONE 'UTC')::date
                       + make_interval(months => i);
        EXECUTE format(
            'CREATE TABLE IF NOT EXISTS %I PARTITION OF user_activity_logs FOR VALUES FROM (%L) TO (%L)',
            'user_activity_logs_' || to_char(month_start, 'YYYY_MM'),
            month_start::timestamp AT TIME ZONE 'UTC',
            (month_start + interval '1 month')::timestamp AT TIME ZONE 'UTC'
        );
    END LOOP;
END
$$"#,
    )
    .execute(pool)
    .await?;
    Ok(())
}
