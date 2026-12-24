//! `permissions` 資料表的 Entity 與查詢。

use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, ConnectionTrait, QueryOrder, SqlErr};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "permissions")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    #[sea_orm(unique)]
    pub code: String,
    pub name: String,
    pub resource: String,
    pub description: Option<String>,
    pub created_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}

pub async fn list_all(
    db: &impl ConnectionTrait,
    resource: Option<&str>,
) -> Result<Vec<Model>, DbErr> {
    let mut query = Entity::find();
    if let Some(resource) = resource {
        query = query.filter(Column::Resource.eq(resource));
    }
    query.order_by_asc(Column::Code).all(db).await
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

/// 建立權限；若 `code` 重複回傳 `Ok(None)`。
pub async fn create(
    db: &impl ConnectionTrait,
    code: &str,
    name: &str,
    resource: &str,
    description: Option<String>,
) -> Result<Option<Model>, DbErr> {
    let row = ActiveModel {
        code: Set(code.to_owned()),
        name: Set(name.to_owned()),
        resource: Set(resource.to_owned()),
        description: Set(description),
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

pub async fn delete_by_id(db: &impl ConnectionTrait, id: Uuid) -> Result<bool, DbErr> {
    let res = Entity::delete_by_id(id).exec(db).await?;
    Ok(res.rows_affected > 0)
}
