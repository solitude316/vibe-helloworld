//! 全域日誌初始化模組（基於 `tracing` + `tracing-subscriber`）。
//!
//! 所有日誌統一輸出至 `stdout`，並自動透過 `tracing-log` 接管 Rocket 與其他使用 `log` crate 的套件。
//! 層級與格式可分別透過環境變數 `RUST_LOG` 與 `LOG_FORMAT` 控制。

use std::io::{self, IsTerminal};

use tracing_subscriber::EnvFilter;

/// 未設定 `RUST_LOG` 時的預設過濾規則：
/// 本專案輸出 `info` 以上；Rocket、SeaORM、SQLx 等外部套件預設只輸出 `warn` 以上，
/// 避免與本專案的請求日誌重複，也避免預設印出一般 SQL 查詢。
pub const DEFAULT_LOG_FILTER: &str = "warn,hello=info";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Pretty,
    Json,
}

/// 初始化全域 `tracing` subscriber（可重複呼叫，後續呼叫會靜默略過）。
pub fn init() {
    let raw_filter = std::env::var("RUST_LOG").ok();
    let (filter, filter_error) = build_env_filter(raw_filter.as_deref());

    let raw_format = std::env::var("LOG_FORMAT").ok();
    let (format, invalid_format) = parse_log_format(raw_format.as_deref());

    // 僅在輸出端為互動式終端機時啟用 ANSI 顏色；JSON 格式永遠停用 ANSI。
    let is_tty = io::stdout().is_terminal();

    let result = match format {
        LogFormat::Text => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(io::stdout)
            .with_ansi(is_tty)
            .compact()
            .try_init(),
        LogFormat::Pretty => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(io::stdout)
            .with_ansi(is_tty)
            .pretty()
            .try_init(),
        LogFormat::Json => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(io::stdout)
            .with_ansi(false)
            .json()
            .with_current_span(true)
            .with_span_list(false)
            .try_init(),
    };

    if result.is_ok() {
        if let Some(err) = filter_error {
            tracing::warn!(
                error = %err,
                default_filter = DEFAULT_LOG_FILTER,
                "invalid RUST_LOG, falling back to default filter"
            );
        }
        if let Some(bad) = invalid_format {
            tracing::warn!(
                log_format = %bad,
                "invalid LOG_FORMAT (expected text, pretty, or json), falling back to text"
            );
        }
    }
}

fn parse_log_format(raw: Option<&str>) -> (LogFormat, Option<String>) {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return (LogFormat::Text, None);
    };
    match value.to_ascii_lowercase().as_str() {
        "text" | "compact" => (LogFormat::Text, None),
        "pretty" => (LogFormat::Pretty, None),
        "json" => (LogFormat::Json, None),
        _ => (LogFormat::Text, Some(value.to_owned())),
    }
}

fn build_env_filter(raw: Option<&str>) -> (EnvFilter, Option<String>) {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return (EnvFilter::new(DEFAULT_LOG_FILTER), None);
    };
    match EnvFilter::try_new(value) {
        Ok(filter) => (filter, None),
        Err(err) => (EnvFilter::new(DEFAULT_LOG_FILTER), Some(err.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_log_formats_case_insensitively() {
        assert_eq!(parse_log_format(None), (LogFormat::Text, None));
        assert_eq!(parse_log_format(Some("")), (LogFormat::Text, None));
        assert_eq!(parse_log_format(Some("  ")), (LogFormat::Text, None));
        assert_eq!(parse_log_format(Some("text")), (LogFormat::Text, None));
        assert_eq!(parse_log_format(Some("COMPACT")), (LogFormat::Text, None));
        assert_eq!(parse_log_format(Some("Pretty")), (LogFormat::Pretty, None));
        assert_eq!(parse_log_format(Some(" JSON ")), (LogFormat::Json, None));
    }

    #[test]
    fn unknown_log_format_falls_back_to_text_with_warning_value() {
        assert_eq!(
            parse_log_format(Some("xml")),
            (LogFormat::Text, Some("xml".to_owned()))
        );
    }

    #[test]
    fn builds_default_and_custom_env_filters() {
        let expected_default = EnvFilter::new(DEFAULT_LOG_FILTER).to_string();

        let (default_filter, err) = build_env_filter(None);
        assert!(err.is_none());
        assert_eq!(default_filter.to_string(), expected_default);

        let (custom, err) = build_env_filter(Some("hello=debug,sqlx::query=debug"));
        assert!(err.is_none());
        assert!(custom.to_string().contains("hello=debug"));

        let (fallback, err) = build_env_filter(Some("hello=not_a_level"));
        assert!(err.is_some());
        assert_eq!(fallback.to_string(), expected_default);
    }
}
