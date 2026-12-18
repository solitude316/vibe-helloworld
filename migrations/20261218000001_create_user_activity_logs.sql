CREATE TABLE user_activity_logs (
    id           BIGINT GENERATED ALWAYS AS IDENTITY,
    user_id      UUID,
    action       VARCHAR(64) NOT NULL,
    status       VARCHAR(16) NOT NULL,
    target_type  VARCHAR(50),
    target_id    VARCHAR(64),
    ip_address   INET,
    user_agent   TEXT,
    request_id   VARCHAR(64),
    metadata     JSONB,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (id, created_at),
    CONSTRAINT chk_activity_status CHECK (status IN ('success', 'failed'))
) PARTITION BY RANGE (created_at);
