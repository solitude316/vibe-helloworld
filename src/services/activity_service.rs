use std::net::IpAddr;
use std::time::Duration;

use rocket::serde::json::Value;
use rocket::tokio;
use sea_orm::DatabaseConnection;
use uuid::Uuid;

use crate::models::activity_log::{self, NewActivityLog};

/// 發出請求的用戶端資訊，由 Controller 從 HTTP 請求取得。
pub struct ClientInfo {
    pub ip_address: Option<IpAddr>,
    pub user_agent: Option<String>,
    pub request_id: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ActivityStatus {
    Success,
    Failed,
}

impl ActivityStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failed => "failed",
        }
    }
}

pub struct Activity<'a> {
    pub user_id: Option<Uuid>,
    pub action: &'a str,
    pub status: ActivityStatus,
    pub target_type: Option<&'a str>,
    pub target_id: Option<&'a str>,
    pub metadata: Option<Value>,
}

impl<'a> Activity<'a> {
    pub fn new(action: &'a str, status: ActivityStatus) -> Self {
        Self {
            user_id: None,
            action,
            status,
            target_type: None,
            target_id: None,
            metadata: None,
        }
    }
}

/// 記錄使用者的行為到 `user_activity_logs`。
#[derive(Clone)]
pub struct ActivityService {
    db: DatabaseConnection,
}

impl ActivityService {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    /// 寫入一筆紀錄。紀錄屬於輔助資料，失敗時只寫入伺服器 log，不影響呼叫端的流程。
    pub async fn record(&self, client: &ClientInfo, activity: Activity<'_>) {
        let log = NewActivityLog {
            user_id: activity.user_id,
            action: activity.action.to_owned(),
            status: activity.status.as_str(),
            target_type: activity.target_type.map(str::to_owned),
            target_id: activity.target_id.map(str::to_owned),
            ip_address: client.ip_address,
            user_agent: client.user_agent.clone(),
            request_id: Some(client.request_id.clone()),
            metadata: activity.metadata,
        };
        if let Err(e) = activity_log::insert(&self.db, log).await {
            tracing::error!(
                action = activity.action,
                request_id = %client.request_id,
                error = %e,
                "failed to record activity"
            );
        }
    }

    pub async fn ensure_partitions(&self) -> Result<(), sea_orm::DbErr> {
        activity_log::ensure_partitions(&self.db).await
    }

    /// 每天檢查一次，讓分割區一直維持到未來 3 個月。
    pub fn spawn_partition_maintenance(&self) {
        let service = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(24 * 60 * 60));
            loop {
                interval.tick().await;
                match service.ensure_partitions().await {
                    Ok(()) => tracing::debug!("user_activity_logs partitions ensured"),
                    Err(e) => {
                        tracing::error!(error = %e, "failed to create user_activity_logs partitions")
                    }
                }
            }
        });
    }
}
