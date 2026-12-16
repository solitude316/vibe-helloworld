use rocket::http::Status;
use rocket::request::{FromRequest, Outcome, Request};

use crate::services::auth_service::AuthService;

/// Request guard：路由加上此參數即需要有效的 `Authorization: Bearer <token>`。
pub struct AuthUser(pub String);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AuthUser {
    type Error = ();

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let account = req.rocket().state::<AuthService>().and_then(|service| {
            let header = req.headers().get_one("Authorization")?;
            service.authenticate(header.strip_prefix("Bearer ")?)
        });
        match account {
            Some(account) => Outcome::Success(AuthUser(account)),
            None => Outcome::Error((Status::Unauthorized, ())),
        }
    }
}
