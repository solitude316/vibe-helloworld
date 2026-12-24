use std::fmt::Display;

use rocket::serde::json::json;
use rocket::tokio::task::spawn_blocking;
use sea_orm::DatabaseConnection;

use super::activity_service::{Activity, ActivityService, ActivityStatus, ClientInfo};
use super::password;
use super::token::{self, TokenCipher, TokenClaims};
use crate::models::{user, user_role};

pub enum AuthError {
    InvalidInput(&'static str),
    AccountExists,
    InvalidCredentials,
    Internal(String),
}

fn internal(e: impl Display) -> AuthError {
    AuthError::Internal(e.to_string())
}

pub struct IssuedToken {
    pub token: String,
    pub expires_in: u64,
}

pub struct AuthService {
    db: DatabaseConnection,
    tokens: TokenCipher,
    activity: ActivityService,
    dummy_hash: String,
}

impl AuthService {
    pub fn new(
        db: DatabaseConnection,
        jwe_key: &[u8; token::KEY_LEN],
        activity: ActivityService,
    ) -> Self {
        Self {
            db,
            activity,
            tokens: TokenCipher::new(jwe_key).expect("failed to initialize JWE"),
            dummy_hash: password::hash("dummy").expect("failed to hash password"),
        }
    }

    /// 建立帳號並回傳帳號名稱。
    pub async fn register(&self, account: String, password: String) -> Result<String, AuthError> {
        if !valid_account(&account) {
            tracing::warn!(reason = "invalid_account", "registration rejected");
            return Err(AuthError::InvalidInput(
                "username must be 1-255 characters without whitespace",
            ));
        }
        if !(8..=128).contains(&password.chars().count()) {
            tracing::warn!(
                account = %account,
                reason = "invalid_password_length",
                "registration rejected"
            );
            return Err(AuthError::InvalidInput("password must be 8-128 characters"));
        }

        let hash = spawn_blocking(move || password::hash(&password))
            .await
            .map_err(internal)?
            .map_err(internal)?;
        if user::create(&self.db, &account, &hash)
            .await
            .map_err(internal)?
        {
            tracing::info!(account = %account, "user registered");
            Ok(account)
        } else {
            tracing::warn!(
                account = %account,
                reason = "account_exists",
                "registration rejected"
            );
            Err(AuthError::AccountExists)
        }
    }

    pub async fn login(
        &self,
        account: &str,
        password: String,
        client: &ClientInfo,
    ) -> Result<IssuedToken, AuthError> {
        let valid = valid_account(account);
        let user = if valid {
            user::find_by_account(&self.db, account)
                .await
                .map_err(internal)?
        } else {
            None
        };

        // 帳號不存在時仍驗證一次假雜湊，避免從回應時間推測帳號是否存在。
        let hash = user
            .as_ref()
            .map_or(&self.dummy_hash, |u| &u.password)
            .clone();
        let matches = spawn_blocking(move || password::verify(&hash, &password))
            .await
            .map_err(internal)?;

        // 失敗原因只寫入紀錄；回應一律是 InvalidCredentials。
        let failure = match &user {
            _ if !valid => Some("invalid_account"),
            None => Some("account_not_found"),
            Some(user) if !user.is_active() => Some("account_inactive"),
            Some(_) if !matches => Some("wrong_password"),
            Some(_) => None,
        };

        let mut activity = Activity::new(
            "login",
            if failure.is_some() {
                ActivityStatus::Failed
            } else {
                ActivityStatus::Success
            },
        );
        activity.user_id = user.as_ref().map(|u| u.id);
        if let Some(reason) = failure {
            tracing::warn!(
                reason = reason,
                request_id = %client.request_id,
                account = valid.then_some(account),
                "user login failed"
            );
            // 格式不合法的帳號（可能含 NUL 等字元）不寫入，以免紀錄寫入失敗。
            activity.metadata = Some(if valid {
                json!({ "reason": reason, "account": account })
            } else {
                json!({ "reason": reason })
            });
        }
        self.activity.record(client, activity).await;

        match user {
            Some(user) if failure.is_none() => {
                let (roles, permissions) = user_role::find_codes_by_user_id(&self.db, user.id)
                    .await
                    .map_err(internal)?;
                let claims = TokenClaims {
                    user_id: user.id,
                    account: user.account.clone(),
                    roles,
                    permissions,
                };
                let issued = IssuedToken {
                    token: self.tokens.issue(&claims).map_err(internal)?,
                    expires_in: token::TTL_SECS,
                };
                tracing::info!(
                    user_id = %user.id,
                    role_count = claims.roles.len(),
                    permission_count = claims.permissions.len(),
                    request_id = %client.request_id,
                    "user logged in"
                );
                Ok(issued)
            }
            _ => Err(AuthError::InvalidCredentials),
        }
    }

    /// 驗證 token 並回傳內嵌的使用者身份、角色與權限。
    pub fn authenticate(&self, token: &str) -> Option<TokenClaims> {
        self.tokens.verify(token)
    }
}

/// 對應 `users.account varchar(255)`；控制字元（含 PostgreSQL 不接受的 NUL）一律拒絕。
fn valid_account(account: &str) -> bool {
    !account.is_empty()
        && account.chars().count() <= 255
        && !account.chars().any(|c| c.is_whitespace() || c.is_control())
}
