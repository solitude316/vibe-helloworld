//! `users` 資料表的 Entity 與查詢。

use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, TryInsertResult};

pub const STATUS_ACTIVE: &str = "active";

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "users")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(unique)]
    pub account: String,
    /// Argon2 雜湊，不是明文密碼。
    pub password: String,
    pub status: String,
    pub created_at: DateTimeWithTimeZone,
    pub updated_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}

impl Model {
    pub fn is_active(&self) -> bool {
        self.status == STATUS_ACTIVE
    }
}

pub async fn find_by_id(
    db: &DatabaseConnection,
    id: Uuid,
) -> Result<Option<Model>, DbErr> {
    Entity::find_by_id(id).one(db).await
}

pub async fn find_by_account(
    db: &DatabaseConnection,
    account: &str,
) -> Result<Option<Model>, DbErr> {
    Entity::find()
        .filter(Column::Account.eq(account))
        .one(db)
        .await
}

/// 寫入啟用中的新帳號；帳號已存在時回傳 `false`（依賴 `users.account` 的 UNIQUE 約束）。
/// `id`、`created_at`、`updated_at` 由資料庫預設值產生。
pub async fn create(
    db: &DatabaseConnection,
    account: &str,
    password_hash: &str,
) -> Result<bool, DbErr> {
    let user = ActiveModel {
        account: Set(account.to_owned()),
        password: Set(password_hash.to_owned()),
        status: Set(STATUS_ACTIVE.to_owned()),
        ..Default::default()
    };
    let result = Entity::insert(user)
        .on_conflict_do_nothing_on([Column::Account])
        .exec_without_returning(db)
        .await?;
    Ok(matches!(result, TryInsertResult::Inserted(n) if n == 1))
}
