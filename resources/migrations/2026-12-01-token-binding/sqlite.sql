BEGIN IMMEDIATE;

CREATE TABLE auth_one_time_tokens_v2 (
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

INSERT INTO auth_one_time_tokens_v2 (subject_uuid, purpose, binding, credential_hash, created_at, expires_at, used_at)
SELECT subject_uuid, purpose, binding, credential_hash, created_at, expires_at, used_at
FROM auth_one_time_tokens;

DROP TABLE auth_one_time_tokens;
ALTER TABLE auth_one_time_tokens_v2 RENAME TO auth_one_time_tokens;

CREATE INDEX auth_one_time_tokens_cleanup
    ON auth_one_time_tokens(expires_at, used_at);

COMMIT;
