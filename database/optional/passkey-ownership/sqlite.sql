-- Fresh local installation only. Replaces the verifier's two stock tables.
-- Enable PRAGMA foreign_keys on every connection before using this schema.
CREATE TABLE api_passkey_owners (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    account_version BIGINT NOT NULL,
    tenant_id TEXT NOT NULL,
    rp_id TEXT NOT NULL,
    raw_handle TEXT NOT NULL CHECK (length(CAST(raw_handle AS BLOB)) BETWEEN 1 AND 64),
    encoded_handle TEXT NOT NULL CHECK (length(encoded_handle) BETWEEN 4 AND 88),
    PRIMARY KEY (user_id, tenant_id, rp_id),
    UNIQUE (tenant_id, rp_id, raw_handle),
    UNIQUE (tenant_id, rp_id, encoded_handle)
) WITHOUT ROWID;

CREATE TABLE webauthn_credentials (
    tenant_id TEXT NOT NULL,
    rp_id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    user_handle TEXT NOT NULL,
    public_key_pem TEXT NOT NULL,
    algorithm INTEGER NOT NULL,
    sign_count INTEGER NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    revision TEXT NOT NULL,
    attestation_type TEXT,
    aaguid TEXT,
    created_at INTEGER NOT NULL,
    backup_eligible INTEGER NOT NULL CHECK (backup_eligible IN (0, 1)),
    backup_state INTEGER NOT NULL CHECK (backup_state IN (0, 1)),
    uv_initialized INTEGER NOT NULL CHECK (uv_initialized IN (0, 1)),
    PRIMARY KEY (tenant_id, rp_id, credential_id),
    FOREIGN KEY (tenant_id, rp_id, user_handle)
        REFERENCES api_passkey_owners (tenant_id, rp_id, encoded_handle) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX webauthn_credentials_user_idx
    ON webauthn_credentials (tenant_id, rp_id, user_handle, credential_id);

CREATE TABLE webauthn_challenges (
    tenant_id TEXT NOT NULL,
    rp_id TEXT NOT NULL,
    context_id TEXT NOT NULL,
    ceremony TEXT NOT NULL CHECK (ceremony IN ('registration', 'authentication')),
    user_handle TEXT NOT NULL,
    challenge_digest TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, rp_id, context_id, ceremony, user_handle, challenge_digest),
    FOREIGN KEY (tenant_id, rp_id, user_handle)
        REFERENCES api_passkey_owners (tenant_id, rp_id, raw_handle) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX webauthn_challenges_expiry_idx ON webauthn_challenges (tenant_id, rp_id, expires_at);
CREATE INDEX webauthn_challenges_owner_idx ON webauthn_challenges (tenant_id, rp_id, user_handle);

CREATE TABLE api_passkey_ceremonies (
    digest TEXT NOT NULL PRIMARY KEY,
    user_id INTEGER NOT NULL,
    tenant_id TEXT NOT NULL,
    rp_id TEXT NOT NULL,
    account_version BIGINT NOT NULL,
    operation VARCHAR(12) NOT NULL,
    family_id TEXT NOT NULL,
    origin TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    FOREIGN KEY (user_id, tenant_id, rp_id)
        REFERENCES api_passkey_owners (user_id, tenant_id, rp_id) ON DELETE CASCADE
);
CREATE INDEX api_passkey_ceremonies_expiry_idx ON api_passkey_ceremonies (expires_at);
