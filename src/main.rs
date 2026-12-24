#[macro_use]
extern crate rocket;

mod controllers;
mod logging;
mod models;
mod services;
#[cfg(test)]
mod tests;
mod views;

use controllers::{auth_controller, error_controller, rbac_controller, request_logger};
use rocket::{Build, Rocket};
use sea_orm::{DatabaseConnection, SqlxPostgresConnector};
use services::activity_service::ActivityService;
use services::auth_service::AuthService;
use services::rbac_service::RbacService;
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
    // 在 Rocket 啟動前初始化全域日誌，統一接管 Rocket、SeaORM、SQLx 與本專案日誌。
    logging::init();

    let rocket = rocket::build();
    let url: String = rocket
        .figment()
        .extract_inner("database_url")
        .expect("請設定 ROCKET_DATABASE_URL");
    let pool = PgPoolOptions::new().connect(&url).await.unwrap_or_else(|e| {
        tracing::error!(error = %e, "failed to connect to PostgreSQL");
        panic!("無法連線到 PostgreSQL");
    });
    if let Err(e) = MIGRATOR.run(&pool).await {
        tracing::error!(error = %e, "database migration failed");
        panic!("資料庫 migration 失敗");
    }
    tracing::info!("database connected and migrations applied");

    // 分割區是輔助功能：失敗時只記錄錯誤，資料會先寫入 DEFAULT 分割區。
    let activity = ActivityService::new(connect(pool.clone()));
    if let Err(e) = activity.ensure_partitions().await {
        tracing::error!(error = %e, "failed to create user_activity_logs partitions");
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
        .attach(request_logger::RequestLogger)
        .manage(AuthService::new(db.clone(), &key, activity.clone()))
        .manage(RbacService::new(db, activity.clone()))
        .manage(activity)
        .mount("/api", auth_controller::routes())
        .mount("/api", rbac_controller::routes())
        .register("/", error_controller::catchers())
}

/// migration 使用 sqlx；應用程式的資料存取透過 SeaORM，兩者共用同一個連線池。
fn connect(pool: PgPool) -> DatabaseConnection {
    SqlxPostgresConnector::from_sqlx_postgres_pool(pool)
}
