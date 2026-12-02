CREATE TABLE auth_one_time_tokens (
    subject_uuid CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    purpose VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    binding VARCHAR(256) NULL,
    binding_key VARBINARY(1026) GENERATED ALWAYS AS (
        COALESCE(CONCAT(_binary'b:', CAST(binding AS BINARY)), _binary'')
    ) STORED NOT NULL,
    credential_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
    created_at DATETIME(6) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    used_at DATETIME(6) NULL,
    UNIQUE KEY auth_one_time_tokens_scope (subject_uuid, purpose, binding_key),
    INDEX idx_auth_one_time_tokens_cleanup (expires_at, used_at)
) ENGINE=InnoDB;
