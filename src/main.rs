#[macro_use]
extern crate rocket;

mod controllers;
mod models;
mod services;
#[cfg(test)]
mod tests;
mod views;

use controllers::{auth_controller, error_controller};
use rocket::{Build, Rocket};
use services::auth_service::AuthService;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

#[launch]
async fn rocket() -> Rocket<Build> {
    match dotenvy::dotenv() {
        Err(e) if !e.not_found() => panic!(".env 格式錯誤"),
        _ => {}
    }
    let rocket = rocket::build();
    let url: String = rocket
        .figment()
        .extract_inner("database_url")
        .expect("請設定 ROCKET_DATABASE_URL");
    let pool = PgPoolOptions::new()
        .connect(&url)
        .await
        .expect("無法連線到 PostgreSQL");
    MIGRATOR.run(&pool).await.expect("資料庫 migration 失敗");
    configure(rocket, pool)
}

fn configure(rocket: Rocket<Build>, pool: PgPool) -> Rocket<Build> {
    let secret: String = rocket
        .figment()
        .extract_inner("jwt_secret")
        .expect("請設定 ROCKET_JWT_SECRET");
    assert!(secret.len() >= 32, "jwt_secret 至少需要 32 bytes");

    rocket
        .manage(AuthService::new(pool, &secret))
        .mount("/api", auth_controller::routes())
        .register("/", error_controller::catchers())
}
