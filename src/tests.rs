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
    pool
}

async fn client() -> (Client, PgPool) {
    let pool = test_pool().await;
    let figment =
        rocket::Config::figment().merge(("jwt_secret", "test-secret-test-secret-test-secret"));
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
