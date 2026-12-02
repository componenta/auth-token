CREATE TABLE auth_one_time_tokens (
    subject_uuid TEXT NOT NULL,
    purpose TEXT NOT NULL,
    binding TEXT NULL,
    binding_key TEXT COLLATE BINARY GENERATED ALWAYS AS (COALESCE('b:' || binding, '')) VIRTUAL NOT NULL,
    credential_hash TEXT NOT NULL PRIMARY KEY,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT NULL,
    UNIQUE (subject_uuid, purpose, binding_key)
);

CREATE INDEX auth_one_time_tokens_cleanup
    ON auth_one_time_tokens(expires_at, used_at);
