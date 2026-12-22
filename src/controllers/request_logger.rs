//! HTTP 請求日誌與伺服器啟動資訊 Fairing。

use std::time::Instant;

use rocket::fairing::{Fairing, Info, Kind};
use rocket::{Data, Orbit, Request, Response, Rocket};

use super::client_info::request_id;

/// 記錄請求開始時間，使用專用型別避免與其他 request-local cache 衝突。
struct RequestStart(Option<Instant>);

pub struct RequestLogger;

#[rocket::async_trait]
impl Fairing for RequestLogger {
    fn info(&self) -> Info {
        Info {
            name: "Request Logger",
            kind: Kind::Liftoff | Kind::Request | Kind::Response,
        }
    }

    async fn on_liftoff(&self, rocket: &Rocket<Orbit>) {
        let config = rocket.config();
        tracing::info!(
            address = %config.address,
            port = config.port,
            profile = %config.profile,
            "rocket server listening"
        );
    }

    async fn on_request(&self, req: &mut Request<'_>, _data: &mut Data<'_>) {
        req.local_cache(|| RequestStart(Some(Instant::now())));
        // 預先解析並快取 request_id，讓後續 Guard、Controller 與 Response 共用同一值。
        let _ = request_id(req);
    }

    async fn on_response<'r>(&self, req: &'r Request<'_>, res: &mut Response<'r>) {
        let req_id = request_id(req);
        res.set_raw_header("X-Request-Id", req_id.to_owned());

        let latency_ms = req
            .local_cache(|| RequestStart(None))
            .0
            .map_or(0, |start| start.elapsed().as_millis() as u64);
        let method = req.method();
        // 只記錄 path，不記錄 query string，避免潛在的敏感參數外洩到日誌。
        let path = req.uri().path().as_str();
        let status = res.status().code;
        let client_ip = req.remote().map(|addr| addr.ip().to_string());

        if status >= 500 {
            tracing::error!(
                request_id = %req_id,
                method = %method,
                path = %path,
                status = status,
                latency_ms = latency_ms,
                client_ip = client_ip.as_deref(),
                "http request completed"
            );
        } else if status >= 400 {
            tracing::warn!(
                request_id = %req_id,
                method = %method,
                path = %path,
                status = status,
                latency_ms = latency_ms,
                client_ip = client_ip.as_deref(),
                "http request completed"
            );
        } else {
            tracing::info!(
                request_id = %req_id,
                method = %method,
                path = %path,
                status = status,
                latency_ms = latency_ms,
                client_ip = client_ip.as_deref(),
                "http request completed"
            );
        }
    }
}
