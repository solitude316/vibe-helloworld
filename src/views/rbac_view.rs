use rocket::serde::Serialize;

use crate::models::user_role::AssignedRole;
use crate::models::{permission, role};
use crate::services::rbac_service::{RoleDetail, UserRolesSummary};

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]
pub struct PermissionView {
    pub id: String,
    pub code: String,
    pub name: String,
    pub resource: String,
    pub description: Option<String>,
    pub created_at: String,
}

impl From<permission::Model> for PermissionView {
    fn from(model: permission::Model) -> Self {
        Self {
            id: model.id.to_string(),
            code: model.code,
            name: model.name,
            resource: model.resource,
            description: model.description,
            created_at: model.created_at.to_rfc3339(),
        }
    }
}

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]
pub struct RoleView {
    pub id: String,
    pub code: String,
    pub name: String,
    pub description: Option<String>,
    pub is_system: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl From<role::Model> for RoleView {
    fn from(model: role::Model) -> Self {
        Self {
            id: model.id.to_string(),
            code: model.code,
            name: model.name,
            description: model.description,
            is_system: model.is_system,
            created_at: model.created_at.to_rfc3339(),
            updated_at: model.updated_at.to_rfc3339(),
        }
    }
}

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]
pub struct RoleDetailView {
    pub id: String,
    pub code: String,
    pub name: String,
    pub description: Option<String>,
    pub is_system: bool,
    pub created_at: String,
    pub updated_at: String,
    pub permissions: Vec<PermissionView>,
}

impl From<RoleDetail> for RoleDetailView {
    fn from(detail: RoleDetail) -> Self {
        Self {
            id: detail.role.id.to_string(),
            code: detail.role.code,
            name: detail.role.name,
            description: detail.role.description,
            is_system: detail.role.is_system,
            created_at: detail.role.created_at.to_rfc3339(),
            updated_at: detail.role.updated_at.to_rfc3339(),
            permissions: detail.permissions.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]
pub struct AssignedRoleView {
    pub id: String,
    pub code: String,
    pub name: String,
    pub is_system: bool,
    pub assigned_by: Option<String>,
    pub assigned_at: String,
}

impl From<AssignedRole> for AssignedRoleView {
    fn from(item: AssignedRole) -> Self {
        Self {
            id: item.role.id.to_string(),
            code: item.role.code,
            name: item.role.name,
            is_system: item.role.is_system,
            assigned_by: item.assigned_by.map(|id| id.to_string()),
            assigned_at: item.assigned_at.to_rfc3339(),
        }
    }
}

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]
pub struct UserRolesView {
    pub user_id: String,
    pub username: String,
    pub roles: Vec<AssignedRoleView>,
    pub permissions: Vec<PermissionView>,
}

impl From<UserRolesSummary> for UserRolesView {
    fn from(summary: UserRolesSummary) -> Self {
        Self {
            user_id: summary.user_id.to_string(),
            username: summary.account,
            roles: summary.roles.into_iter().map(Into::into).collect(),
            permissions: summary.permissions.into_iter().map(Into::into).collect(),
        }
    }
}
