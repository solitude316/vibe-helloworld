use rocket::http::Status;
use rocket::serde::json::Json;
use rocket::{Catcher, Request};

use super::client_info::request_id;
use crate::services::auth_service::AuthError;
use crate::views::error_view::ErrorView;

pub type ApiError = (Status, Json<ErrorView>);

/// 將 Service 的錯誤對應到 HTTP 狀態碼。
pub fn from_auth_error(e: AuthError) -> ApiError {
    let (status, message) = match e {
        AuthError::InvalidInput(message) => (Status::UnprocessableEntity, message),
        AuthError::AccountExists => (Status::Conflict, "username already exists"),
        AuthError::InvalidCredentials => (Status::Unauthorized, "Unauthorized"),
        AuthError::Internal(detail) => {
            // 詳細原因只寫入 log，不回傳給用戶端。
            tracing::error!(error = %detail, "internal server error");
            (Status::InternalServerError, "Internal Server Error")
        }
    };
    (status, Json(ErrorView::new(message)))
}

#[catch(default)]
fn default_catcher(status: Status, req: &Request<'_>) -> Json<ErrorView> {
    if status.code >= 500 {
        tracing::error!(
            request_id = %request_id(req),
            status = status.code,
            path = %req.uri().path().as_str(),
            "unhandled server error"
        );
    }
    Json(ErrorView::new(status.reason_lossy()))
}

pub fn catchers() -> Vec<Catcher> {
    catchers![default_catcher]
}
