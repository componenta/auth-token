CREATE TABLE auth_one_time_tokens (
    subject_uuid UUID NOT NULL,
    purpose VARCHAR(64) NOT NULL,
    binding VARCHAR(256) NULL,
    binding_key VARCHAR(258) COLLATE "C" GENERATED ALWAYS AS (COALESCE('b:' || binding, '')) STORED NOT NULL,
    credential_hash CHAR(64) NOT NULL PRIMARY KEY,
    created_at TIMESTAMP(6) WITHOUT TIME ZONE NOT NULL,
    expires_at TIMESTAMP(6) WITHOUT TIME ZONE NOT NULL,
    used_at TIMESTAMP(6) WITHOUT TIME ZONE NULL,
    UNIQUE (subject_uuid, purpose, binding_key)
);

CREATE INDEX idx_auth_one_time_tokens_cleanup
    ON auth_one_time_tokens(expires_at, used_at);
