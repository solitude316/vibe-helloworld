use rocket::http::Status;
use rocket::serde::json::Json;
use rocket::serde::Deserialize;
use rocket::{Route, State};
use uuid::Uuid;

use super::auth_guard::{
    PermissionsRead, PermissionsWrite, RequirePermission, RolesRead, RolesWrite, UserRolesRead,
    UserRolesWrite,
};
use super::error_controller::{from_rbac_error, ApiError};
use crate::services::activity_service::ClientInfo;
use crate::services::rbac_service::{
    CreatePermissionInput, CreateRoleInput, RbacError, RbacService, UpdateRoleInput,
};
use crate::views::rbac_view::{PermissionView, RoleDetailView, RoleView, UserRolesView};

#[derive(Deserialize)]
#[serde(crate = "rocket::serde")]
struct CreateRoleBody {
    code: String,
    name: String,
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(crate = "rocket::serde")]
struct UpdateRoleBody {
    code: Option<String>,
    name: String,
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(crate = "rocket::serde")]
struct SetRolePermissionsBody {
    permission_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(crate = "rocket::serde")]
struct CreatePermissionBody {
    code: String,
    name: String,
    resource: String,
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(crate = "rocket::serde")]
struct AssignRoleBody {
    role_id: String,
}

fn parse_uuid(raw: &str, err_msg: &'static str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw).map_err(|_| from_rbac_error(RbacError::InvalidInput(err_msg)))
}

#[get("/roles")]
async fn list_roles(
    _auth: RequirePermission<RolesRead>,
    service: &State<RbacService>,
) -> Result<Json<Vec<RoleView>>, ApiError> {
    let roles = service.list_roles().await.map_err(from_rbac_error)?;
    Ok(Json(roles.into_iter().map(Into::into).collect()))
}

#[get("/roles/<id>")]
async fn get_role(
    id: &str,
    _auth: RequirePermission<RolesRead>,
    service: &State<RbacService>,
) -> Result<Json<RoleDetailView>, ApiError> {
    let role_id = parse_uuid(id, "invalid role_id")?;
    let detail = service.get_role(role_id).await.map_err(from_rbac_error)?;
    Ok(Json(detail.into()))
}

#[post("/roles", data = "<body>")]
async fn create_role(
    body: Json<CreateRoleBody>,
    auth: RequirePermission<RolesWrite>,
    client: ClientInfo,
    service: &State<RbacService>,
) -> Result<(Status, Json<RoleView>), ApiError> {
    let body = body.into_inner();
    let created = service
        .create_role(
            auth.user_id,
            CreateRoleInput {
                code: body.code,
                name: body.name,
                description: body.description,
            },
            &client,
        )
        .await
        .map_err(from_rbac_error)?;
    Ok((Status::Created, Json(created.into())))
}

#[put("/roles/<id>", data = "<body>")]
async fn update_role(
    id: &str,
    body: Json<UpdateRoleBody>,
    auth: RequirePermission<RolesWrite>,
    client: ClientInfo,
    service: &State<RbacService>,
) -> Result<Json<RoleView>, ApiError> {
    let role_id = parse_uuid(id, "invalid role_id")?;
    let body = body.into_inner();
    let updated = service
        .update_role(
            auth.user_id,
            role_id,
            UpdateRoleInput {
                code: body.code,
                name: body.name,
                description: body.description,
            },
            &client,
        )
        .await
        .map_err(from_rbac_error)?;
    Ok(Json(updated.into()))
}

#[delete("/roles/<id>")]
async fn delete_role(
    id: &str,
    auth: RequirePermission<RolesWrite>,
    client: ClientInfo,
    service: &State<RbacService>,
) -> Result<Status, ApiError> {
    let role_id = parse_uuid(id, "invalid role_id")?;
    service
        .delete_role(auth.user_id, role_id, &client)
        .await
        .map_err(from_rbac_error)?;
    Ok(Status::NoContent)
}

#[put("/roles/<id>/permissions", data = "<body>")]
async fn set_role_permissions(
    id: &str,
    body: Json<SetRolePermissionsBody>,
    auth: RequirePermission<RolesWrite>,
    client: ClientInfo,
    service: &State<RbacService>,
) -> Result<Json<RoleDetailView>, ApiError> {
    let role_id = parse_uuid(id, "invalid role_id")?;
    let permission_ids = body
        .into_inner()
        .permission_ids
        .into_iter()
        .map(|raw| parse_uuid(&raw, "invalid permission_id"))
        .collect::<Result<Vec<_>, _>>()?;
    let detail = service
        .set_role_permissions(auth.user_id, role_id, permission_ids, &client)
        .await
        .map_err(from_rbac_error)?;
    Ok(Json(detail.into()))
}

#[get("/permissions?<resource>")]
async fn list_permissions(
    resource: Option<&str>,
    _auth: RequirePermission<PermissionsRead>,
    service: &State<RbacService>,
) -> Result<Json<Vec<PermissionView>>, ApiError> {
    let perms = service
        .list_permissions(resource)
        .await
        .map_err(from_rbac_error)?;
    Ok(Json(perms.into_iter().map(Into::into).collect()))
}

#[post("/permissions", data = "<body>")]
async fn create_permission(
    body: Json<CreatePermissionBody>,
    auth: RequirePermission<PermissionsWrite>,
    client: ClientInfo,
    service: &State<RbacService>,
) -> Result<(Status, Json<PermissionView>), ApiError> {
    let body = body.into_inner();
    let created = service
        .create_permission(
            auth.user_id,
            CreatePermissionInput {
                code: body.code,
                name: body.name,
                resource: body.resource,
                description: body.description,
            },
            &client,
        )
        .await
        .map_err(from_rbac_error)?;
    Ok((Status::Created, Json(created.into())))
}

#[delete("/permissions/<id>")]
async fn delete_permission(
    id: &str,
    auth: RequirePermission<PermissionsWrite>,
    client: ClientInfo,
    service: &State<RbacService>,
) -> Result<Status, ApiError> {
    let permission_id = parse_uuid(id, "invalid permission_id")?;
    service
        .delete_permission(auth.user_id, permission_id, &client)
        .await
        .map_err(from_rbac_error)?;
    Ok(Status::NoContent)
}

#[get("/users/<user_id>/roles")]
async fn list_user_roles(
    user_id: &str,
    _auth: RequirePermission<UserRolesRead>,
    service: &State<RbacService>,
) -> Result<Json<UserRolesView>, ApiError> {
    let target_user_id = parse_uuid(user_id, "invalid user_id")?;
    let summary = service
        .list_user_roles(target_user_id)
        .await
        .map_err(from_rbac_error)?;
    Ok(Json(summary.into()))
}

#[post("/users/<user_id>/roles", data = "<body>")]
async fn assign_user_role(
    user_id: &str,
    body: Json<AssignRoleBody>,
    auth: RequirePermission<UserRolesWrite>,
    client: ClientInfo,
    service: &State<RbacService>,
) -> Result<(Status, Json<UserRolesView>), ApiError> {
    let target_user_id = parse_uuid(user_id, "invalid user_id")?;
    let role_id = parse_uuid(&body.into_inner().role_id, "invalid role_id")?;
    let summary = service
        .assign_role(auth.user_id, target_user_id, role_id, &client)
        .await
        .map_err(from_rbac_error)?;
    Ok((Status::Created, Json(summary.into())))
}

#[delete("/users/<user_id>/roles/<role_id>")]
async fn revoke_user_role(
    user_id: &str,
    role_id: &str,
    auth: RequirePermission<UserRolesWrite>,
    client: ClientInfo,
    service: &State<RbacService>,
) -> Result<Status, ApiError> {
    let target_user_id = parse_uuid(user_id, "invalid user_id")?;
    let role_id = parse_uuid(role_id, "invalid role_id")?;
    service
        .revoke_role(auth.user_id, target_user_id, role_id, &client)
        .await
        .map_err(from_rbac_error)?;
    Ok(Status::NoContent)
}

pub fn routes() -> Vec<Route> {
    routes![
        list_roles,
        get_role,
        create_role,
        update_role,
        delete_role,
        set_role_permissions,
        list_permissions,
        create_permission,
        delete_permission,
        list_user_roles,
        assign_user_role,
        revoke_user_role,
    ]
}
