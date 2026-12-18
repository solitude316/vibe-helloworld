use sqlx::{FromRow, PgPool};
use uuid::Uuid;

pub const STATUS_ACTIVE: &str = "active";

#[derive(FromRow)]
pub struct User {
    pub id: Uuid,
    pub account: String,
    /// Argon2 雜湊，不是明文密碼。
    pub password: String,
    pub status: String,
}

impl User {
    pub async fn find_by_account(pool: &PgPool, account: &str) -> sqlx::Result<Option<Self>> {
        sqlx::query_as("SELECT id, account, password, status FROM users WHERE account = $1")
            .bind(account)
            .fetch_optional(pool)
            .await
    }

    pub fn is_active(&self) -> bool {
        self.status == STATUS_ACTIVE
    }

    /// 寫入啟用中的新帳號；帳號已存在時回傳 `false`（依賴 `users.account` 的 UNIQUE 約束）。
    pub async fn create(pool: &PgPool, account: &str, password_hash: &str) -> sqlx::Result<bool> {
        let result = sqlx::query(
            "INSERT INTO users (account, password, status) VALUES ($1, $2, $3)
             ON CONFLICT (account) DO NOTHING",
        )
        .bind(account)
        .bind(password_hash)
        .bind(STATUS_ACTIVE)
        .execute(pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }
}
