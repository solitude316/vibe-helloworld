use std::marker::PhantomData;
use std::ops::Deref;

use rocket::http::Status;
use rocket::request::{FromRequest, Outcome, Request};
use uuid::Uuid;

use super::client_info::request_id;
use crate::services::auth_service::AuthService;

/// Request guard：路由加上此參數即需要有效的 `Authorization: Bearer <token>`。
/// 內含從 JWE token 解出的使用者身份、角色與權限，請求期間免查資料庫。
#[derive(Clone, Debug)]
pub struct AuthUser {
    pub user_id: Uuid,
    pub account: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
}

impl AuthUser {
    pub fn has_permission(&self, code: &str) -> bool {
        self.permissions.iter().any(|p| p == code)
    }

    #[allow(dead_code)]
    pub fn has_role(&self, code: &str) -> bool {
        self.roles.iter().any(|r| r == code)
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AuthUser {
    type Error = ();

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let claims = req.rocket().state::<AuthService>().and_then(|service| {
            let header = req.headers().get_one("Authorization")?;
            service.authenticate(header.strip_prefix("Bearer ")?)
        });
        match claims {
            Some(claims) => Outcome::Success(AuthUser {
                user_id: claims.user_id,
                account: claims.account,
                roles: claims.roles,
                permissions: claims.permissions,
            }),
            None => {
                tracing::warn!(
                    request_id = %request_id(req),
                    path = %req.uri().path().as_str(),
                    "authentication failed: missing or invalid bearer token"
                );
                Outcome::Error((Status::Unauthorized, ()))
            }
        }
    }
}

/// 宣告路由所需權限代碼的型別標記。
pub trait PermissionSpec {
    const CODE: &'static str;
}

/// Request guard：除要求登入外，亦檢查 JWE token 內嵌的權限是否包含 `P::CODE`；
/// 未登入回傳 401，權限不足回傳 403。
pub struct RequirePermission<P: PermissionSpec>(pub AuthUser, PhantomData<P>);

impl<P: PermissionSpec> Deref for RequirePermission<P> {
    type Target = AuthUser;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[rocket::async_trait]
impl<'r, P: PermissionSpec> FromRequest<'r> for RequirePermission<P> {
    type Error = ();

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let user = match req.guard::<AuthUser>().await {
            Outcome::Success(user) => user,
            Outcome::Error(err) => return Outcome::Error(err),
            Outcome::Forward(status) => return Outcome::Forward(status),
        };

        if user.has_permission(P::CODE) {
            Outcome::Success(RequirePermission(user, PhantomData))
        } else {
            tracing::warn!(
                request_id = %request_id(req),
                user_id = %user.user_id,
                required_permission = P::CODE,
                path = %req.uri().path().as_str(),
                "authorization failed: missing required permission"
            );
            Outcome::Error((Status::Forbidden, ()))
        }
    }
}

macro_rules! define_permission {
    ($name:ident, $code:literal) => {
        pub struct $name;
        impl PermissionSpec for $name {
            const CODE: &'static str = $code;
        }
    };
}

define_permission!(RolesRead, "roles:read");
define_permission!(RolesWrite, "roles:write");
define_permission!(PermissionsRead, "permissions:read");
define_permission!(PermissionsWrite, "permissions:write");
define_permission!(UserRolesRead, "user_roles:read");
define_permission!(UserRolesWrite, "user_roles:write");
