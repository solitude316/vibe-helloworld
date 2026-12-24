//! Controller：接收 HTTP 請求、呼叫 Service，再以 View 回應。

pub mod auth_controller;
mod auth_guard;
mod client_info;
pub mod error_controller;
pub mod rbac_controller;
pub mod request_logger;
