//! `role_permissions` 關聯資料表的 Entity 與查詢。

use std::collections::HashSet;

use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, ConnectionTrait};

use super::permission;

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "role_permissions")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub role_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub permission_id: Uuid,
    pub created_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}

/// 查詢單一角色擁有的所有權限（依 `code` 排序）。
pub async fn find_permissions_by_role_id(
    db: &impl ConnectionTrait,
    role_id: Uuid,
) -> Result<Vec<permission::Model>, DbErr> {
    find_permissions_by_role_ids(db, &[role_id]).await
}

/// 查詢多個角色聯集擁有的所有權限（去重並依 `code` 排序）。
pub async fn find_permissions_by_role_ids(
    db: &impl ConnectionTrait,
    role_ids: &[Uuid],
) -> Result<Vec<permission::Model>, DbErr> {
    if role_ids.is_empty() {
        return Ok(Vec::new());
    }
    let links = Entity::find()
        .filter(Column::RoleId.is_in(role_ids.iter().copied()))
        .all(db)
        .await?;
    let mut seen = HashSet::with_capacity(links.len());
    let perm_ids: Vec<Uuid> = links
        .into_iter()
        .map(|link| link.permission_id)
        .filter(|id| seen.insert(*id))
        .collect();
    permission::find_by_ids(db, &perm_ids).await
}

/// 以呼叫端提供的 transaction 或連線，將指定角色的權限整批替換為 `permission_ids`。
pub async fn replace_for_role(
    db: &impl ConnectionTrait,
    role_id: Uuid,
    permission_ids: &[Uuid],
) -> Result<(), DbErr> {
    Entity::delete_many()
        .filter(Column::RoleId.eq(role_id))
        .exec(db)
        .await?;
    if !permission_ids.is_empty() {
        let rows: Vec<ActiveModel> = permission_ids
            .iter()
            .map(|&permission_id| ActiveModel {
                role_id: Set(role_id),
                permission_id: Set(permission_id),
                ..Default::default()
            })
            .collect();
        Entity::insert_many(rows).exec(db).await?;
    }
    Ok(())
}
