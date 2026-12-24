//! Service：商業邏輯，不依賴 HTTP 或 Rocket 的請求與回應型別。

pub mod activity_service;
pub mod auth_service;
mod password;
pub mod rbac_service;
pub mod token;
