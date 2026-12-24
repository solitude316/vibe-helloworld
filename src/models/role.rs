//! `roles` 資料表的 Entity 與查詢。

use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, ConnectionTrait, QueryOrder, SqlErr};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "roles")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(unique)]
    pub code: String,
    pub name: String,
    pub description: Option<String>,
    pub is_system: bool,
    pub created_at: DateTimeWithTimeZone,
    pub updated_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}

pub async fn list_all(db: &impl ConnectionTrait) -> Result<Vec<Model>, DbErr> {
    Entity::find().order_by_asc(Column::Code).all(db).await
}

pub async fn find_by_id(db: &impl ConnectionTrait, id: Uuid) -> Result<Option<Model>, DbErr> {
    Entity::find_by_id(id).one(db).await
}

pub async fn find_by_ids(
    db: &impl ConnectionTrait,
    ids: &[Uuid],
) -> Result<Vec<Model>, DbErr> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    Entity::find()
        .filter(Column::Id.is_in(ids.iter().copied()))
        .order_by_asc(Column::Code)
        .all(db)
        .await
}

/// 建立非系統角色；若 `code` 重複回傳 `Ok(None)`。
pub async fn create(
    db: &impl ConnectionTrait,
    code: &str,
    name: &str,
    description: Option<String>,
) -> Result<Option<Model>, DbErr> {
    let row = ActiveModel {
        code: Set(code.to_owned()),
        name: Set(name.to_owned()),
        description: Set(description),
        is_system: Set(false),
        ..Default::default()
    };
    match Entity::insert(row).exec_with_returning(db).await {
        Ok(model) => Ok(Some(model)),
        Err(err) if matches!(err.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// 更新角色；若 `code` 與其他角色重複回傳 `Ok(None)`。
pub async fn update(
    db: &impl ConnectionTrait,
    existing: Model,
    code: String,
    name: String,
    description: Option<String>,
) -> Result<Option<Model>, DbErr> {
    let mut row: ActiveModel = existing.into();
    row.code = Set(code);
    row.name = Set(name);
    row.description = Set(description);
    row.updated_at = Set(ChronoUtc::now().fixed_offset());
    match row.update(db).await {
        Ok(model) => Ok(Some(model)),
        Err(err) if matches!(err.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

pub async fn delete_by_id(db: &impl ConnectionTrait, id: Uuid) -> Result<bool, DbErr> {
    let res = Entity::delete_by_id(id).exec(db).await?;
    Ok(res.rows_affected > 0)
}
