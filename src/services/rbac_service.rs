use std::collections::HashSet;
use std::fmt::Display;

use rocket::serde::json::json;
use sea_orm::{DatabaseConnection, TransactionTrait};
use uuid::Uuid;

use super::activity_service::{Activity, ActivityService, ActivityStatus, ClientInfo};
use crate::models::user_role::AssignedRole;
use crate::models::{permission, role, role_permission, user, user_role};

pub enum RbacError {
    InvalidInput(&'static str),
    NotFound(&'static str),
    AlreadyExists(&'static str),
    SystemRoleProtected(&'static str),
    Internal(String),
}

fn internal(e: impl Display) -> RbacError {
    RbacError::Internal(e.to_string())
}

pub struct CreateRoleInput {
    pub code: String,
    pub name: String,
    pub description: Option<String>,
}

pub struct UpdateRoleInput {
    pub code: Option<String>,
    pub name: String,
    pub description: Option<String>,
}

pub struct CreatePermissionInput {
    pub code: String,
    pub name: String,
    pub resource: String,
    pub description: Option<String>,
}

pub struct RoleDetail {
    pub role: role::Model,
    pub permissions: Vec<permission::Model>,
}

pub struct UserRolesSummary {
    pub user_id: Uuid,
    pub account: String,
    pub roles: Vec<AssignedRole>,
    pub permissions: Vec<permission::Model>,
}

pub struct RbacService {
    db: DatabaseConnection,
    activity: ActivityService,
}

impl RbacService {
    pub fn new(db: DatabaseConnection, activity: ActivityService) -> Self {
        Self { db, activity }
    }

    pub async fn list_roles(&self) -> Result<Vec<role::Model>, RbacError> {
        role::list_all(&self.db).await.map_err(internal)
    }

    pub async fn get_role(&self, role_id: Uuid) -> Result<RoleDetail, RbacError> {
        let role = role::find_by_id(&self.db, role_id)
            .await
            .map_err(internal)?
            .ok_or(RbacError::NotFound("role not found"))?;
        let permissions = role_permission::find_permissions_by_role_id(&self.db, role.id)
            .await
            .map_err(internal)?;
        Ok(RoleDetail { role, permissions })
    }

    pub async fn create_role(
        &self,
        actor_id: Uuid,
        input: CreateRoleInput,
        client: &ClientInfo,
    ) -> Result<role::Model, RbacError> {
        if !valid_role_code(&input.code) {
            return Err(RbacError::InvalidInput(
                "role code must be 1-64 ASCII letters, digits, '_', '-', or ':'",
            ));
        }
        let name = normalize_name(&input.name, 100)
            .ok_or(RbacError::InvalidInput("role name must be 1-100 characters"))?;
        let description = normalize_description(input.description)?;

        let created = role::create(&self.db, &input.code, &name, description)
            .await
            .map_err(internal)?
            .ok_or(RbacError::AlreadyExists("role code already exists"))?;

        tracing::info!(
            actor_id = %actor_id,
            role_id = %created.id,
            role_code = %created.code,
            request_id = %client.request_id,
            "role created"
        );
        self.record_audit(
            actor_id,
            client,
            "role.create",
            "role",
            created.id,
            json!({ "code": created.code, "name": created.name }),
        )
        .await;
        Ok(created)
    }

    pub async fn update_role(
        &self,
        actor_id: Uuid,
        role_id: Uuid,
        input: UpdateRoleInput,
        client: &ClientInfo,
    ) -> Result<role::Model, RbacError> {
        let existing = role::find_by_id(&self.db, role_id)
            .await
            .map_err(internal)?
            .ok_or(RbacError::NotFound("role not found"))?;

        let new_code = match input.code {
            Some(code) => {
                if !valid_role_code(&code) {
                    return Err(RbacError::InvalidInput(
                        "role code must be 1-64 ASCII letters, digits, '_', '-', or ':'",
                    ));
                }
                if existing.is_system && code != existing.code {
                    return Err(RbacError::SystemRoleProtected(
                        "system role code cannot be changed",
                    ));
                }
                code
            }
            None => existing.code.clone(),
        };
        let name = normalize_name(&input.name, 100)
            .ok_or(RbacError::InvalidInput("role name must be 1-100 characters"))?;
        let description = normalize_description(input.description)?;

        let updated = role::update(&self.db, existing, new_code, name, description)
            .await
            .map_err(internal)?
            .ok_or(RbacError::AlreadyExists("role code already exists"))?;

        tracing::info!(
            actor_id = %actor_id,
            role_id = %updated.id,
            role_code = %updated.code,
            request_id = %client.request_id,
            "role updated"
        );
        self.record_audit(
            actor_id,
            client,
            "role.update",
            "role",
            updated.id,
            json!({ "code": updated.code, "name": updated.name }),
        )
        .await;
        Ok(updated)
    }

    pub async fn delete_role(
        &self,
        actor_id: Uuid,
        role_id: Uuid,
        client: &ClientInfo,
    ) -> Result<(), RbacError> {
        let existing = role::find_by_id(&self.db, role_id)
            .await
            .map_err(internal)?
            .ok_or(RbacError::NotFound("role not found"))?;
        if existing.is_system {
            return Err(RbacError::SystemRoleProtected(
                "system role cannot be deleted",
            ));
        }

        role::delete_by_id(&self.db, role_id)
            .await
            .map_err(internal)?;

        tracing::info!(
            actor_id = %actor_id,
            role_id = %existing.id,
            role_code = %existing.code,
            request_id = %client.request_id,
            "role deleted"
        );
        self.record_audit(
            actor_id,
            client,
            "role.delete",
            "role",
            existing.id,
            json!({ "code": existing.code }),
        )
        .await;
        Ok(())
    }

    pub async fn set_role_permissions(
        &self,
        actor_id: Uuid,
        role_id: Uuid,
        permission_ids: Vec<Uuid>,
        client: &ClientInfo,
    ) -> Result<RoleDetail, RbacError> {
        let role = role::find_by_id(&self.db, role_id)
            .await
            .map_err(internal)?
            .ok_or(RbacError::NotFound("role not found"))?;

        let mut seen = HashSet::with_capacity(permission_ids.len());
        let deduped: Vec<Uuid> = permission_ids
            .into_iter()
            .filter(|id| seen.insert(*id))
            .collect();

        let permissions = permission::find_by_ids(&self.db, &deduped)
            .await
            .map_err(internal)?;
        if permissions.len() != deduped.len() {
            return Err(RbacError::NotFound("one or more permissions not found"));
        }

        let txn = self.db.begin().await.map_err(internal)?;
        role_permission::replace_for_role(&txn, role.id, &deduped)
            .await
            .map_err(internal)?;
        txn.commit().await.map_err(internal)?;

        let perm_codes: Vec<&str> = permissions.iter().map(|p| p.code.as_str()).collect();
        tracing::info!(
            actor_id = %actor_id,
            role_id = %role.id,
            role_code = %role.code,
            permission_count = permissions.len(),
            request_id = %client.request_id,
            "role permissions updated"
        );
        self.record_audit(
            actor_id,
            client,
            "role.set_permissions",
            "role",
            role.id,
            json!({ "role_code": role.code, "permissions": perm_codes }),
        )
        .await;

        Ok(RoleDetail { role, permissions })
    }

    pub async fn list_permissions(
        &self,
        resource: Option<&str>,
    ) -> Result<Vec<permission::Model>, RbacError> {
        let filter = resource.map(str::trim).filter(|s| !s.is_empty());
        if let Some(res) = filter {
            if !valid_resource(res) {
                return Err(RbacError::InvalidInput(
                    "resource must be 1-50 ASCII letters, digits, '_', or '-'",
                ));
            }
        }
        permission::list_all(&self.db, filter)
            .await
            .map_err(internal)
    }

    pub async fn create_permission(
        &self,
        actor_id: Uuid,
        input: CreatePermissionInput,
        client: &ClientInfo,
    ) -> Result<permission::Model, RbacError> {
        if !valid_permission_code(&input.code) {
            return Err(RbacError::InvalidInput(
                "permission code must be 1-100 ASCII letters, digits, '_', '-', ':', or '.'",
            ));
        }
        let name = normalize_name(&input.name, 100).ok_or(RbacError::InvalidInput(
            "permission name must be 1-100 characters",
        ))?;
        if !valid_resource(&input.resource) {
            return Err(RbacError::InvalidInput(
                "resource must be 1-50 ASCII letters, digits, '_', or '-'",
            ));
        }
        let description = normalize_description(input.description)?;

        let created =
            permission::create(&self.db, &input.code, &name, &input.resource, description)
                .await
                .map_err(internal)?
                .ok_or(RbacError::AlreadyExists("permission code already exists"))?;

        tracing::info!(
            actor_id = %actor_id,
            permission_id = %created.id,
            permission_code = %created.code,
            request_id = %client.request_id,
            "permission created"
        );
        self.record_audit(
            actor_id,
            client,
            "permission.create",
            "permission",
            created.id,
            json!({ "code": created.code, "resource": created.resource }),
        )
        .await;
        Ok(created)
    }

    pub async fn delete_permission(
        &self,
        actor_id: Uuid,
        permission_id: Uuid,
        client: &ClientInfo,
    ) -> Result<(), RbacError> {
        let existing = permission::find_by_id(&self.db, permission_id)
            .await
            .map_err(internal)?
            .ok_or(RbacError::NotFound("permission not found"))?;

        permission::delete_by_id(&self.db, permission_id)
            .await
            .map_err(internal)?;

        tracing::info!(
            actor_id = %actor_id,
            permission_id = %existing.id,
            permission_code = %existing.code,
            request_id = %client.request_id,
            "permission deleted"
        );
        self.record_audit(
            actor_id,
            client,
            "permission.delete",
            "permission",
            existing.id,
            json!({ "code": existing.code }),
        )
        .await;
        Ok(())
    }

    pub async fn list_user_roles(
        &self,
        target_user_id: Uuid,
    ) -> Result<UserRolesSummary, RbacError> {
        let target = user::find_by_id(&self.db, target_user_id)
            .await
            .map_err(internal)?
            .ok_or(RbacError::NotFound("user not found"))?;
        let (roles, permissions) = user_role::find_user_access(&self.db, target.id)
            .await
            .map_err(internal)?;
        Ok(UserRolesSummary {
            user_id: target.id,
            account: target.account,
            roles,
            permissions,
        })
    }

    pub async fn assign_role(
        &self,
        actor_id: Uuid,
        target_user_id: Uuid,
        role_id: Uuid,
        client: &ClientInfo,
    ) -> Result<UserRolesSummary, RbacError> {
        let target = user::find_by_id(&self.db, target_user_id)
            .await
            .map_err(internal)?
            .ok_or(RbacError::NotFound("user not found"))?;
        let role = role::find_by_id(&self.db, role_id)
            .await
            .map_err(internal)?
            .ok_or(RbacError::NotFound("role not found"))?;

        let inserted = user_role::assign(&self.db, target.id, role.id, Some(actor_id))
            .await
            .map_err(internal)?;
        if !inserted {
            return Err(RbacError::AlreadyExists("user already has this role"));
        }

        tracing::info!(
            actor_id = %actor_id,
            target_user_id = %target.id,
            role_id = %role.id,
            role_code = %role.code,
            request_id = %client.request_id,
            "role assigned to user"
        );
        self.record_audit(
            actor_id,
            client,
            "user_role.assign",
            "user",
            target.id,
            json!({ "role_id": role.id.to_string(), "role_code": role.code }),
        )
        .await;

        let (roles, permissions) = user_role::find_user_access(&self.db, target.id)
            .await
            .map_err(internal)?;
        Ok(UserRolesSummary {
            user_id: target.id,
            account: target.account,
            roles,
            permissions,
        })
    }

    pub async fn revoke_role(
        &self,
        actor_id: Uuid,
        target_user_id: Uuid,
        role_id: Uuid,
        client: &ClientInfo,
    ) -> Result<(), RbacError> {
        let target = user::find_by_id(&self.db, target_user_id)
            .await
            .map_err(internal)?
            .ok_or(RbacError::NotFound("user not found"))?;
        let role = role::find_by_id(&self.db, role_id)
            .await
            .map_err(internal)?
            .ok_or(RbacError::NotFound("role not found"))?;

        let removed = user_role::revoke(&self.db, target.id, role.id)
            .await
            .map_err(internal)?;
        if !removed {
            return Err(RbacError::NotFound("user does not have this role"));
        }

        tracing::info!(
            actor_id = %actor_id,
            target_user_id = %target.id,
            role_id = %role.id,
            role_code = %role.code,
            request_id = %client.request_id,
            "role revoked from user"
        );
        self.record_audit(
            actor_id,
            client,
            "user_role.revoke",
            "user",
            target.id,
            json!({ "role_id": role.id.to_string(), "role_code": role.code }),
        )
        .await;
        Ok(())
    }

    async fn record_audit(
        &self,
        actor_id: Uuid,
        client: &ClientInfo,
        action: &str,
        target_type: &str,
        target_id: Uuid,
        metadata: rocket::serde::json::Value,
    ) {
        let target_id_str = target_id.to_string();
        let mut activity = Activity::new(action, ActivityStatus::Success);
        activity.user_id = Some(actor_id);
        activity.target_type = Some(target_type);
        activity.target_id = Some(&target_id_str);
        activity.metadata = Some(metadata);
        self.activity.record(client, activity).await;
    }
}

fn valid_role_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':'))
}

fn valid_permission_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 100
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.'))
}

fn valid_resource(resource: &str) -> bool {
    !resource.is_empty()
        && resource.len() <= 50
        && resource
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn normalize_name(name: &str, max_chars: usize) -> Option<String> {
    let trimmed = name.trim();
    let count = trimmed.chars().count();
    if count == 0 || count > max_chars || trimmed.chars().any(char::is_control) {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn normalize_description(desc: Option<String>) -> Result<Option<String>, RbacError> {
    let Some(raw) = desc else {
        return Ok(None);
    };
    if raw
        .chars()
        .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
    {
        return Err(RbacError::InvalidInput(
            "description contains invalid control characters",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_owned()))
    }
}
