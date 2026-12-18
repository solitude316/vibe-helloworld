-- 每月分割區由應用程式建立（models/activity_log.rs 的 ensure_partitions）。
-- DEFAULT 分割區接住沒有對應月份分割區的資料，避免寫入失敗。
CREATE TABLE user_activity_logs_default PARTITION OF user_activity_logs DEFAULT;

CREATE INDEX idx_activity_user_time   ON user_activity_logs (user_id, created_at DESC);
CREATE INDEX idx_activity_action_time ON user_activity_logs (action, created_at DESC);
CREATE INDEX idx_activity_target      ON user_activity_logs (target_type, target_id, created_at DESC);
CREATE INDEX idx_activity_request_id  ON user_activity_logs (request_id) WHERE request_id IS NOT NULL;
