ALTER TABLE auth_one_time_tokens
    ADD COLUMN binding_key VARCHAR(258) COLLATE "C" GENERATED ALWAYS AS (COALESCE('b:' || binding, '')) STORED NOT NULL,
    DROP CONSTRAINT auth_one_time_tokens_pkey,
    DROP CONSTRAINT auth_one_time_tokens_credential_hash_key,
    ADD PRIMARY KEY (credential_hash),
    ADD UNIQUE (subject_uuid, purpose, binding_key);
