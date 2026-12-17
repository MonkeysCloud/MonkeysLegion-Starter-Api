CREATE TABLE auth_totp_enrollments (
    digest CHAR(64) PRIMARY KEY,
    user_id BIGINT NOT NULL,
    token_version INTEGER NOT NULL,
    secret_ciphertext TEXT NOT NULL,
    expires_at BIGINT NOT NULL
);

CREATE INDEX auth_totp_enrollments_expiry ON auth_totp_enrollments (expires_at);

CREATE TABLE auth_totp_recovery_codes (
    user_id BIGINT NOT NULL,
    digest CHAR(64) NOT NULL,
    PRIMARY KEY (user_id, digest)
);
