//! `user_activity_logs` 資料表的 Entity 與分割區維護。

use std::net::IpAddr;

use sea_orm::entity::prelude::*;
use sea_orm::prelude::{IpNetwork, Json};
use sea_orm::ActiveValue::Set;

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "user_activity_logs")]
pub struct Model {
    /// `GENERATED ALWAYS AS IDENTITY`，由資料庫產生。
    #[sea_orm(primary_key)]
    pub id: i64,
    pub user_id: Option<Uuid>,
    pub action: String,
    /// `success` 或 `failed`（資料表的 CHECK 約束）。
    pub status: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub ip_address: Option<IpNetwork>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
    pub metadata: Option<Json>,
    /// 分割鍵，也是主鍵的一部分；預設值 `now()` 由資料庫產生。
    #[sea_orm(primary_key, auto_increment = false)]
    pub created_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}

/// 一筆新紀錄；未列出的欄位由資料庫產生。
pub struct NewActivityLog {
    pub user_id: Option<Uuid>,
    pub action: String,
    pub status: &'static str,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub ip_address: Option<IpAddr>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
    pub metadata: Option<Json>,
}

pub async fn insert(db: &DatabaseConnection, log: NewActivityLog) -> Result<(), DbErr> {
    let row = ActiveModel {
        user_id: Set(log.user_id),
        action: Set(log.action),
        status: Set(log.status.to_owned()),
        target_type: Set(log.target_type),
        target_id: Set(log.target_id),
        ip_address: Set(log.ip_address.map(IpNetwork::from)),
        user_agent: Set(log.user_agent),
        request_id: Set(log.request_id),
        metadata: Set(log.metadata),
        ..Default::default()
    };
    Entity::insert(row).exec_without_returning(db).await?;
    Ok(())
}

/// 建立本月與未來 3 個月的分割區（以 UTC 月份為界，名稱如 `user_activity_logs_2026_12`）。
///
/// 分割區是 PostgreSQL 的 DDL，ORM 無法表達，因此直接執行 SQL。
/// 可重複執行；advisory lock 避免多個伺服器同時建立。
/// 若 DEFAULT 分割區已有某月份的資料，該月份會建立失敗並回傳錯誤。
pub async fn ensure_partitions(db: &DatabaseConnection) -> Result<(), DbErr> {
    db.execute_unprepared(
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
    .await?;
    Ok(())
}
