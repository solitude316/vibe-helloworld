use std::convert::Infallible;

use rocket::request::{FromRequest, Outcome, Request};
use uuid::Uuid;

use crate::services::activity_service::ClientInfo;

const MAX_USER_AGENT_CHARS: usize = 512;
/// 對應 `user_activity_logs.request_id varchar(64)`。
const MAX_REQUEST_ID_CHARS: usize = 64;

/// 存放於 Rocket request-local cache，確保同一個 HTTP 請求在日誌、回應標頭與
/// `user_activity_logs` 之間共用同一個 `request_id`。
struct CachedRequestId(String);

/// 取得（或首次產生並快取）當前請求的 `request_id`。
/// 優先採用格式合法的 `X-Request-Id` 以便與上游系統串接；格式不符或未提供則產生 UUID v4。
pub(crate) fn request_id<'r>(req: &'r Request<'_>) -> &'r str {
    &req.local_cache(|| {
        let id = req
            .headers()
            .get_one("X-Request-Id")
            .filter(|id| {
                !id.is_empty()
                    && id.len() <= MAX_REQUEST_ID_CHARS
                    && id.bytes().all(|b| b.is_ascii_graphic())
            })
            .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
        CachedRequestId(id)
    })
    .0
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ClientInfo {
    type Error = Infallible;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let headers = req.headers();

        Outcome::Success(ClientInfo {
            // 直接連線的 IP。不採用可被偽造的 X-Real-IP / X-Forwarded-For。
            ip_address: req.remote().map(|addr| addr.ip()),
            user_agent: headers
                .get_one("User-Agent")
                .map(|ua| ua.chars().take(MAX_USER_AGENT_CHARS).collect()),
            request_id: request_id(req).to_owned(),
        })
    }
}
