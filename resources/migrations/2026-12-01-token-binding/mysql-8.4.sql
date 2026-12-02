ALTER TABLE auth_one_time_tokens
    ADD COLUMN binding_key VARBINARY(1026) GENERATED ALWAYS AS (
        COALESCE(CONCAT(_binary'b:', CAST(binding AS BINARY)), _binary'')
    ) STORED NOT NULL,
    DROP PRIMARY KEY,
    DROP INDEX credential_hash,
    ADD PRIMARY KEY (credential_hash),
    ADD UNIQUE KEY auth_one_time_tokens_scope (subject_uuid, purpose, binding_key);
