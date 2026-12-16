use sqlx::{FromRow, PgPool};

const STATUS_ACTIVE: &str = "active";

#[derive(FromRow)]
pub struct User {
    pub account: String,
    /// Argon2 雜湊，不是明文密碼。
    pub password: String,
}

impl User {
    pub async fn find_active(pool: &PgPool, account: &str) -> sqlx::Result<Option<Self>> {
        sqlx::query_as("SELECT account, password FROM users WHERE account = $1 AND status = $2")
            .bind(account)
            .bind(STATUS_ACTIVE)
            .fetch_optional(pool)
            .await
    }

    /// 寫入新帳號；帳號已存在時回傳 `false`（依賴 `users.account` 的 UNIQUE 約束）。
    pub async fn insert(&self, pool: &PgPool) -> sqlx::Result<bool> {
        let result = sqlx::query(
            "INSERT INTO users (account, password, status) VALUES ($1, $2, $3)
             ON CONFLICT (account) DO NOTHING",
        )
        .bind(&self.account)
        .bind(&self.password)
        .bind(STATUS_ACTIVE)
        .execute(pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }
}
