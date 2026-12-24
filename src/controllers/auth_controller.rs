use rocket::http::Status;
use rocket::serde::json::Json;
use rocket::serde::Deserialize;
use rocket::{Route, State};

use super::auth_guard::AuthUser;
use super::error_controller::{from_auth_error, ApiError};
use crate::services::activity_service::ClientInfo;
use crate::services::auth_service::AuthService;
use crate::views::auth_view::{MeView, TokenView, UserView};

#[derive(Deserialize)]
#[serde(crate = "rocket::serde")]
struct Credentials {
    username: String,
    password: String,
}

#[post("/register", data = "<body>")]
async fn register(
    body: Json<Credentials>,
    service: &State<AuthService>,
) -> Result<(Status, Json<UserView>), ApiError> {
    let Credentials { username, password } = body.into_inner();
    let username = service
        .register(username, password)
        .await
        .map_err(from_auth_error)?;
    Ok((Status::Created, Json(UserView { username })))
}

#[post("/login", data = "<body>")]
async fn login(
    body: Json<Credentials>,
    client: ClientInfo,
    service: &State<AuthService>,
) -> Result<Json<TokenView>, ApiError> {
    let Credentials { username, password } = body.into_inner();
    let issued = service
        .login(&username, password, &client)
        .await
        .map_err(from_auth_error)?;
    Ok(Json(issued.into()))
}

#[get("/me")]
fn me(user: AuthUser) -> Json<MeView> {
    Json(MeView {
        id: user.user_id.to_string(),
        username: user.account,
        roles: user.roles,
        permissions: user.permissions,
    })
}

pub fn routes() -> Vec<Route> {
    routes![register, login, me]
}
