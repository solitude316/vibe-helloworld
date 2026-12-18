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
use sea_orm::{DatabaseConnection, SqlxPostgresConnector};
use services::activity_service::ActivityService;
use services::auth_service::AuthService;
use services::token;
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

    // 分割區是輔助功能：失敗時只記錄錯誤，資料會先寫入 DEFAULT 分割區。
    let activity = ActivityService::new(connect(pool.clone()));
    if let Err(e) = activity.ensure_partitions().await {
        error!("failed to create user_activity_logs partitions: {e}");
    }
    activity.spawn_partition_maintenance();
    configure(rocket, pool)
}

fn configure(rocket: Rocket<Build>, pool: PgPool) -> Rocket<Build> {
    let hex_key: String = rocket
        .figment()
        .extract_inner("jwe_key")
        .expect("請設定 ROCKET_JWE_KEY");
    let mut key = [0; token::KEY_LEN];
    hex::decode_to_slice(&hex_key, &mut key)
        .expect("ROCKET_JWE_KEY 必須是 64 個十六進位字元（openssl rand -hex 32）");

    let db = connect(pool);
    let activity = ActivityService::new(db.clone());
    rocket
        .manage(AuthService::new(db, &key, activity.clone()))
        .manage(activity)
        .mount("/api", auth_controller::routes())
        .register("/", error_controller::catchers())
}

/// migration 使用 sqlx；應用程式的資料存取透過 SeaORM，兩者共用同一個連線池。
fn connect(pool: PgPool) -> DatabaseConnection {
    SqlxPostgresConnector::from_sqlx_postgres_pool(pool)
}
