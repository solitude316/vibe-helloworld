use std::convert::Infallible;

use rocket::request::{FromRequest, Outcome, Request};
use uuid::Uuid;

use crate::services::activity_service::ClientInfo;

const MAX_USER_AGENT_CHARS: usize = 512;
/// 對應 `user_activity_logs.request_id varchar(64)`。
const MAX_REQUEST_ID_CHARS: usize = 64;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ClientInfo {
    type Error = Infallible;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = req.headers();
        // 採用 X-Request-Id 以便與上游系統串接；格式不符就自行產生。
        let request_id = headers
            .get_one("X-Request-Id")
            .filter(|id| {
                !id.is_empty()
                    && id.len() <= MAX_REQUEST_ID_CHARS
                    && id.bytes().all(|b| b.is_ascii_graphic())
            })
            .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);

        Outcome::Success(ClientInfo {
            // 直接連線的 IP。不採用可被偽造的 X-Real-IP / X-Forwarded-For。
            ip_address: req.remote().map(|addr| addr.ip()),
            user_agent: headers
                .get_one("User-Agent")
                .map(|ua| ua.chars().take(MAX_USER_AGENT_CHARS).collect()),
            request_id,
        })
    }
}
