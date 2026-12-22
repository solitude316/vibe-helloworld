use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::{json, Value};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;

/// 將 search_path 指向 `pg_temp`，migration 建立的都是暫存表：
/// 不會讀寫真實資料，連線關閉後自動消失。
/// 暫存表只屬於單一連線，因此連線池固定為一條連線。
async fn test_pool() -> PgPool {
    dotenvy::dotenv().ok();
    let url = std::env::var("ROCKET_DATABASE_URL").expect("請設定 ROCKET_DATABASE_URL");
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap()
        .options([("search_path", "pg_temp")]);
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap();
    super::MIGRATOR.run(&pool).await.unwrap();
    crate::models::activity_log::ensure_partitions(&super::connect(pool.clone()))
        .await
        .unwrap();
    pool
}

async fn client() -> (Client, PgPool) {
    let pool = test_pool().await;
    let figment = rocket::Config::figment().merge(("jwe_key", "ab".repeat(32)));
    let rocket = super::configure(rocket::custom(figment), pool.clone());
    (Client::tracked(rocket).await.unwrap(), pool)
}

async fn post(client: &Client, path: &str, username: &str, password: &str) -> (Status, Value) {
    let res = client
        .post(format!("/api/{path}"))
        .header(ContentType::JSON)
        .body(json!({ "username": username, "password": password }).to_string())
        .dispatch()
        .await;
    (res.status(), res.into_json().await.unwrap())
}

#[rocket::async_test]
async fn register_then_login_returns_usable_token() {
    let (client, pool) = client().await;
    let (status, _) = post(&client, "register", "alice", "correct-password").await;
    assert_eq!(status, Status::Created);

    let stored: String = sqlx::query_scalar("SELECT password FROM users WHERE account = 'alice'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(stored.starts_with("$argon2id$"));

    let (status, body) = post(&client, "login", "alice", "correct-password").await;
    assert_eq!(status, Status::Ok);
    let token = body["access_token"].as_str().unwrap();
    let res = client
        .get("/api/me")
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    assert_eq!(res.status(), Status::Ok);
    assert_eq!(res.into_json::<Value>().await.unwrap()["username"], "alice");
}

#[rocket::async_test]
async fn duplicate_username_is_rejected() {
    let (client, _) = client().await;
    post(&client, "register", "alice", "first-password").await;
    let (status, _) = post(&client, "register", "alice", "second-password").await;
    assert_eq!(status, Status::Conflict);
    let (status, _) = post(&client, "login", "alice", "first-password").await;
    assert_eq!(status, Status::Ok);
}

#[rocket::async_test]
async fn invalid_registration_is_rejected() {
    let (client, _) = client().await;
    for (username, password) in [
        ("", "long-enough"),
        ("a b", "long-enough"),
        ("alice", "short"),
    ] {
        let (status, _) = post(&client, "register", username, password).await;
        assert_eq!(status, Status::UnprocessableEntity);
    }
}

#[rocket::async_test]
async fn failed_logins_are_indistinguishable() {
    let (client, pool) = client().await;
    post(&client, "register", "alice", "correct-password").await;
    let wrong_password = post(&client, "login", "alice", "wrong").await;
    assert_eq!(wrong_password.0, Status::Unauthorized);
    // "dummy" 是假雜湊的密碼，不存在的帳號仍不得通過。
    assert_eq!(wrong_password, post(&client, "login", "bob", "dummy").await);
    assert_eq!(
        wrong_password,
        post(&client, "login", "a\0b", "dummy").await
    );

    sqlx::query("UPDATE users SET status = 'disabled'")
        .execute(&pool)
        .await
        .unwrap();
    let disabled = post(&client, "login", "alice", "correct-password").await;
    assert_eq!(wrong_password, disabled);
}

#[rocket::async_test]
async fn me_requires_valid_token() {
    let (client, _) = client().await;
    let res = client.get("/api/me").dispatch().await;
    assert_eq!(res.status(), Status::Unauthorized);
    let res = client
        .get("/api/me")
        .header(Header::new("Authorization", "Bearer not.a.token"))
        .dispatch()
        .await;
    assert_eq!(res.status(), Status::Unauthorized);
}

async fn login_from(client: &Client, username: &str, password: &str) -> Status {
    client
        .post("/api/login")
        .header(ContentType::JSON)
        .header(Header::new("User-Agent", "test-agent/1.0"))
        .header(Header::new("X-Request-Id", format!("req-{username}")))
        .remote("192.0.2.10:5555".parse().unwrap())
        .body(json!({ "username": username, "password": password }).to_string())
        .dispatch()
        .await
        .status()
}

#[derive(sqlx::FromRow, Debug)]
struct LogRow {
    user_id: Option<uuid::Uuid>,
    action: String,
    status: String,
    ip_address: Option<String>,
    user_agent: Option<String>,
    request_id: Option<String>,
    metadata: Option<String>,
    partition: String,
}

async fn logs(pool: &PgPool) -> Vec<LogRow> {
    sqlx::query_as(
        "SELECT user_id, action, status, host(ip_address) AS ip_address, user_agent,
                request_id, metadata::text AS metadata, tableoid::regclass::text AS partition
         FROM user_activity_logs ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn user_id(pool: &PgPool, account: &str) -> uuid::Uuid {
    sqlx::query_scalar("SELECT id FROM users WHERE account = $1")
        .bind(account)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[rocket::async_test]
async fn successful_login_is_recorded() {
    let (client, pool) = client().await;
    post(&client, "register", "alice", "correct-password").await;
    assert_eq!(
        login_from(&client, "alice", "correct-password").await,
        Status::Ok
    );

    let rows = logs(&pool).await;
    assert_eq!(rows.len(), 1, "register is not recorded");
    let row = &rows[0];
    assert_eq!(row.user_id, Some(user_id(&pool, "alice").await));
    assert_eq!(
        (row.action.as_str(), row.status.as_str()),
        ("login", "success")
    );
    assert_eq!(row.ip_address.as_deref(), Some("192.0.2.10"));
    assert_eq!(row.user_agent.as_deref(), Some("test-agent/1.0"));
    assert_eq!(row.request_id.as_deref(), Some("req-alice"));
    assert_eq!(row.metadata, None);
    // 寫入當月的分割區，而不是 DEFAULT。
    assert!(
        row.partition.starts_with("user_activity_logs_2"),
        "{}",
        row.partition
    );
}

#[rocket::async_test]
async fn failed_logins_are_recorded_with_reason() {
    let (client, pool) = client().await;
    post(&client, "register", "alice", "correct-password").await;
    post(&client, "register", "carol", "correct-password").await;
    sqlx::query("UPDATE users SET status = 'disabled' WHERE account = 'carol'")
        .execute(&pool)
        .await
        .unwrap();

    for (username, password) in [
        ("alice", "wrong-password"),
        ("bob", "whatever"),
        ("carol", "correct-password"),
        ("a\0b", "whatever"),
    ] {
        assert_eq!(
            login_from(&client, username, password).await,
            Status::Unauthorized
        );
    }

    let alice = user_id(&pool, "alice").await;
    let carol = user_id(&pool, "carol").await;
    let rows = logs(&pool).await;
    let actual: Vec<_> = rows
        .iter()
        .map(|r| {
            let metadata: Value =
                rocket::serde::json::from_str(r.metadata.as_deref().unwrap()).unwrap();
            (r.status.as_str(), r.user_id, metadata)
        })
        .collect();
    assert_eq!(
        actual,
        [
            (
                "failed",
                Some(alice),
                json!({ "reason": "wrong_password", "account": "alice" })
            ),
            (
                "failed",
                None,
                json!({ "reason": "account_not_found", "account": "bob" })
            ),
            (
                "failed",
                Some(carol),
                json!({ "reason": "account_inactive", "account": "carol" })
            ),
            ("failed", None, json!({ "reason": "invalid_account" })),
        ]
    );
    // 沒有 X-Request-Id 時自動產生 UUID，且回應標頭與 activity log 使用同一值。
    let res = client
        .post("/api/login")
        .header(ContentType::JSON)
        .body(json!({ "username": "bob", "password": "x" }).to_string())
        .dispatch()
        .await;
    assert_eq!(res.status(), Status::Unauthorized);
    let header_req_id = res.headers().get_one("X-Request-Id").unwrap().to_owned();
    let last = logs(&pool).await.pop().unwrap();
    assert!(uuid::Uuid::parse_str(last.request_id.as_deref().unwrap()).is_ok());
    assert_eq!(last.request_id.as_deref(), Some(header_req_id.as_str()));
    assert_eq!(last.ip_address, None);
}

#[rocket::async_test]
async fn request_id_header_is_preserved_or_regenerated_when_invalid() {
    let (client, _) = client().await;

    let res = client
        .get("/api/me")
        .header(Header::new("X-Request-Id", "upstream-trace-123"))
        .dispatch()
        .await;
    assert_eq!(res.status(), Status::Unauthorized);
    assert_eq!(
        res.headers().get_one("X-Request-Id"),
        Some("upstream-trace-123")
    );

    // 含有非法空白字元的 X-Request-Id 會被捨棄並重新產生 UUID。
    let res = client
        .get("/api/me")
        .header(Header::new("X-Request-Id", "bad id"))
        .dispatch()
        .await;
    assert_eq!(res.status(), Status::Unauthorized);
    let generated = res.headers().get_one("X-Request-Id").unwrap();
    assert_ne!(generated, "bad id");
    assert!(uuid::Uuid::parse_str(generated).is_ok());
}

#[rocket::async_test]
async fn login_still_works_when_logging_fails() {
    let (client, pool) = client().await;
    post(&client, "register", "alice", "correct-password").await;
    sqlx::query("DROP TABLE user_activity_logs")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        login_from(&client, "alice", "correct-password").await,
        Status::Ok
    );
}

#[rocket::async_test]
async fn ensure_partitions_is_idempotent() {
    let pool = test_pool().await;
    crate::models::activity_log::ensure_partitions(&super::connect(pool.clone()))
        .await
        .unwrap();
    let partitions: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
         WHERE i.inhparent = 'user_activity_logs'::regclass ORDER BY 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(partitions.len(), 5, "{partitions:?}");
    assert_eq!(partitions.last().unwrap(), "user_activity_logs_default");
}
