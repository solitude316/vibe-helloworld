use rocket::serde::Serialize;

use crate::services::auth_service::IssuedToken;

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]
pub struct UserView {
    pub username: String,
}

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]
pub struct MeView {
    pub id: String,
    pub username: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
}

#[derive(Serialize)]
#[serde(crate = "rocket::serde")]
pub struct TokenView {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
}

impl From<IssuedToken> for TokenView {
    fn from(issued: IssuedToken) -> Self {
        Self {
            access_token: issued.token,
            token_type: "Bearer",
            expires_in: issued.expires_in,
        }
    }
}
