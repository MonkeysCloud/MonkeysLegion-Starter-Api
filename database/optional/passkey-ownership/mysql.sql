-- Fresh local installation only. Replaces the verifier's two stock tables.
-- Requires users.id BIGINT UNSIGNED, InnoDB, and enabled foreign-key checks.
CREATE TABLE api_passkey_owners (
    user_id BIGINT UNSIGNED NOT NULL,
    account_version BIGINT NOT NULL,
    tenant_id VARBINARY(255) NOT NULL,
    rp_id VARBINARY(253) NOT NULL,
    raw_handle VARBINARY(64) NOT NULL CHECK (OCTET_LENGTH(raw_handle) BETWEEN 1 AND 64),
    encoded_handle VARBINARY(88) NOT NULL CHECK (OCTET_LENGTH(encoded_handle) BETWEEN 4 AND 88),
    PRIMARY KEY (user_id, tenant_id, rp_id),
    UNIQUE KEY api_passkey_owners_raw (tenant_id, rp_id, raw_handle),
    UNIQUE KEY api_passkey_owners_encoded (tenant_id, rp_id, encoded_handle),
    CONSTRAINT api_passkey_owners_account_fk FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

CREATE TABLE webauthn_credentials (
    tenant_id VARBINARY(255) NOT NULL,
    rp_id VARBINARY(253) NOT NULL,
    credential_id VARBINARY(1364) NOT NULL,
    user_handle VARBINARY(88) NOT NULL,
    public_key_pem MEDIUMBLOB NOT NULL,
    algorithm INT NOT NULL,
    sign_count INT UNSIGNED NOT NULL,
    revision BINARY(32) NOT NULL,
    attestation_type MEDIUMBLOB,
    aaguid MEDIUMBLOB,
    created_at BIGINT NOT NULL,
    backup_eligible TINYINT NOT NULL CHECK (backup_eligible IN (0, 1)),
    backup_state TINYINT NOT NULL CHECK (backup_state IN (0, 1)),
    uv_initialized TINYINT NOT NULL CHECK (uv_initialized IN (0, 1)),
    PRIMARY KEY (tenant_id, rp_id, credential_id),
    KEY webauthn_credentials_user_idx (tenant_id, rp_id, user_handle, credential_id),
    CONSTRAINT api_passkey_credentials_owner_fk FOREIGN KEY (tenant_id, rp_id, user_handle)
        REFERENCES api_passkey_owners (tenant_id, rp_id, encoded_handle) ON DELETE CASCADE
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

CREATE TABLE webauthn_challenges (
    tenant_id VARBINARY(255) NOT NULL,
    rp_id VARBINARY(253) NOT NULL,
    context_id VARBINARY(255) NOT NULL,
    ceremony VARBINARY(14) NOT NULL CHECK (ceremony IN ('registration', 'authentication')),
    user_handle VARBINARY(64) NOT NULL,
    challenge_digest BINARY(64) NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, rp_id, context_id, ceremony, user_handle, challenge_digest),
    KEY webauthn_challenges_expiry_idx (tenant_id, rp_id, expires_at),
    KEY webauthn_challenges_owner_idx (tenant_id, rp_id, user_handle),
    CONSTRAINT api_passkey_challenges_owner_fk FOREIGN KEY (tenant_id, rp_id, user_handle)
        REFERENCES api_passkey_owners (tenant_id, rp_id, raw_handle) ON DELETE CASCADE
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

CREATE TABLE api_passkey_ceremonies (
    digest BINARY(64) NOT NULL PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    tenant_id VARBINARY(255) NOT NULL,
    rp_id VARBINARY(253) NOT NULL,
    account_version BIGINT NOT NULL,
    operation VARCHAR(12) NOT NULL,
    family_id VARBINARY(255) NOT NULL,
    origin VARBINARY(255) NOT NULL,
    expires_at BIGINT NOT NULL,
    FOREIGN KEY (user_id, tenant_id, rp_id)
        REFERENCES api_passkey_owners (user_id, tenant_id, rp_id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE INDEX api_passkey_ceremonies_expiry_idx ON api_passkey_ceremonies (expires_at);
