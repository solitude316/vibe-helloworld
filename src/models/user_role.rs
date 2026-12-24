//! `user_roles` 關聯資料表的 Entity 與查詢。

use std::collections::HashMap;

use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue::Set, ConnectionTrait, TryInsertResult};

use super::{permission, role, role_permission};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "user_roles")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub role_id: Uuid,
    pub assigned_by: Option<Uuid>,
    pub created_at: DateTimeWithTimeZone,
}

impl ActiveModelBehavior for ActiveModel {}

/// 使用者被指派的角色與指派中繼資料。
pub struct AssignedRole {
    pub role: role::Model,
    pub assigned_by: Option<Uuid>,
    pub assigned_at: DateTimeWithTimeZone,
}

/// 查詢使用者的所有角色（含指派資訊）與聯集有效權限。
pub async fn find_user_access(
    db: &impl ConnectionTrait,
    user_id: Uuid,
) -> Result<(Vec<AssignedRole>, Vec<permission::Model>), DbErr> {
    let links = Entity::find()
        .filter(Column::UserId.eq(user_id))
        .all(db)
        .await?;
    if links.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let role_ids: Vec<Uuid> = links.iter().map(|link| link.role_id).collect();
    let mut meta_by_role: HashMap<Uuid, (Option<Uuid>, DateTimeWithTimeZone)> = links
        .into_iter()
        .map(|link| (link.role_id, (link.assigned_by, link.created_at)))
        .collect();

    let roles = role::find_by_ids(db, &role_ids).await?;
    let permissions = role_permission::find_permissions_by_role_ids(db, &role_ids).await?;
    let assigned = roles
        .into_iter()
        .filter_map(|role| {
            let (assigned_by, assigned_at) = meta_by_role.remove(&role.id)?;
            Some(AssignedRole {
                role,
                assigned_by,
                assigned_at,
            })
        })
        .collect();

    Ok((assigned, permissions))
}

/// 查詢使用者擁有的角色 code 與權限 code（已排序去重，供登入簽發 JWE 使用）。
pub async fn find_codes_by_user_id(
    db: &impl ConnectionTrait,
    user_id: Uuid,
) -> Result<(Vec<String>, Vec<String>), DbErr> {
    let (assigned, permissions) = find_user_access(db, user_id).await?;
    let role_codes = assigned.into_iter().map(|a| a.role.code).collect();
    let perm_codes = permissions.into_iter().map(|p| p.code).collect();
    Ok((role_codes, perm_codes))
}

/// 指派角色給使用者；若已擁有該角色則回傳 `Ok(false)`。
pub async fn assign(
    db: &impl ConnectionTrait,
    user_id: Uuid,
    role_id: Uuid,
    assigned_by: Option<Uuid>,
) -> Result<bool, DbErr> {
    let row = ActiveModel {
        user_id: Set(user_id),
        role_id: Set(role_id),
        assigned_by: Set(assigned_by),
        ..Default::default()
    };
    let res = Entity::insert(row)
        .on_conflict_do_nothing_on([Column::UserId, Column::RoleId])
        .exec_without_returning(db)
        .await?;
    Ok(matches!(res, TryInsertResult::Inserted(n) if n == 1))
}

/// 移除使用者的指定角色；若原先未指派則回傳 `Ok(false)`。
pub async fn revoke(
    db: &impl ConnectionTrait,
    user_id: Uuid,
    role_id: Uuid,
) -> Result<bool, DbErr> {
    let res = Entity::delete_by_id((user_id, role_id)).exec(db).await?;
    Ok(res.rows_affected > 0)
}
