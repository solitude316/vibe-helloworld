-- IF NOT EXISTS：讓已手動建立 RBAC 資料表的既有資料庫也能直接納入 migration 管理。

CREATE TABLE IF NOT EXISTS roles (
    id          uuid         NOT NULL DEFAULT gen_random_uuid(),
    code        varchar(64)  NOT NULL,
    name        varchar(100) NOT NULL,
    description text,
    is_system   boolean      NOT NULL DEFAULT false,
    created_at  timestamptz  NOT NULL DEFAULT now(),
    updated_at  timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT roles_pkey PRIMARY KEY (id),
    CONSTRAINT roles_code_key UNIQUE (code)
);

CREATE TABLE IF NOT EXISTS permissions (
    id          uuid         NOT NULL DEFAULT gen_random_uuid(),
    code        varchar(100) NOT NULL,
    name        varchar(100) NOT NULL,
    resource    varchar(50)  NOT NULL,
    description text,
    created_at  timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT permissions_pkey PRIMARY KEY (id),
    CONSTRAINT permissions_code_key UNIQUE (code)
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id       uuid        NOT NULL,
    permission_id uuid        NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT role_permissions_pkey PRIMARY KEY (role_id, permission_id),
    CONSTRAINT role_permissions_role_id_fkey
        FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
    CONSTRAINT role_permissions_permission_id_fkey
        FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_role_permissions_permission_id
    ON role_permissions (permission_id);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id     uuid        NOT NULL,
    role_id     uuid        NOT NULL,
    assigned_by uuid,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT user_roles_pkey PRIMARY KEY (user_id, role_id),
    CONSTRAINT user_roles_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT user_roles_role_id_fkey
        FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
    CONSTRAINT user_roles_assigned_by_fkey
        FOREIGN KEY (assigned_by) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_user_roles_role_id
    ON user_roles (role_id);

-- 預設系統角色（is_system = true，不可刪除或變更 code）。
INSERT INTO roles (code, name, description, is_system)
VALUES
    ('admin', '系統管理員', '擁有系統角色與權限管理權限', true),
    ('user', '一般使用者', '預設系統保留的一般使用者角色', true)
ON CONFLICT (code) DO NOTHING;

-- 預設 RBAC 管理權限。
INSERT INTO permissions (code, name, resource, description)
VALUES
    ('roles:read', '檢視角色', 'roles', '查詢角色列表與角色詳情'),
    ('roles:write', '管理角色', 'roles', '新增、修改、刪除角色及設定角色權限'),
    ('permissions:read', '檢視權限', 'permissions', '查詢權限列表'),
    ('permissions:write', '管理權限', 'permissions', '新增與刪除權限'),
    ('user_roles:read', '檢視使用者角色', 'user_roles', '查詢使用者的角色與有效權限'),
    ('user_roles:write', '指派使用者角色', 'user_roles', '指派或移除使用者的角色')
ON CONFLICT (code) DO NOTHING;

-- 將所有預設 RBAC 權限指派給 admin 角色。
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.code IN (
    'roles:read',
    'roles:write',
    'permissions:read',
    'permissions:write',
    'user_roles:read',
    'user_roles:write'
)
WHERE r.code = 'admin'
ON CONFLICT (role_id, permission_id) DO NOTHING;
