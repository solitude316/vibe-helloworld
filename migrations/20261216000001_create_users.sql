-- IF NOT EXISTS：讓已手動建立 users 的既有資料庫也能直接納入 migration 管理。
CREATE TABLE IF NOT EXISTS users (
    id         uuid         NOT NULL DEFAULT gen_random_uuid(),
    account    varchar(255) NOT NULL DEFAULT '',
    password   varchar(255) NOT NULL DEFAULT '',
    status     varchar(10)  NOT NULL,
    created_at timestamptz  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT users_pkey PRIMARY KEY (id),
    CONSTRAINT users_account_key UNIQUE (account)
);
