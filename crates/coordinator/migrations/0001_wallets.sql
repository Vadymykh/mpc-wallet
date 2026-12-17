CREATE TABLE wallets (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 32),
    protocol_version SMALLINT NOT NULL CHECK (protocol_version BETWEEN 0 AND 255),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 32),
    threshold SMALLINT NOT NULL CHECK (threshold BETWEEN 2 AND 16),
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'creating', 'created', 'failed')),
    public_key BYTEA CHECK (octet_length(public_key) = 33),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((status = 'created') = (public_key IS NOT NULL))
);

CREATE TABLE wallet_signers (
    wallet_id BYTEA NOT NULL REFERENCES wallets(id),
    signer_index SMALLINT NOT NULL CHECK (signer_index BETWEEN 0 AND 15),
    signing_key BYTEA NOT NULL CHECK (octet_length(signing_key) = 32),
    encryption_key BYTEA NOT NULL CHECK (octet_length(encryption_key) = 32),
    join_signature BYTEA CHECK (octet_length(join_signature) = 64),
    joined_at TIMESTAMPTZ,
    join_order SMALLINT CHECK (join_order BETWEEN 0 AND 15),
    PRIMARY KEY (wallet_id, signer_index),
    UNIQUE (wallet_id, signing_key),
    UNIQUE (wallet_id, encryption_key),
    UNIQUE (wallet_id, join_order),
    CHECK ((join_signature IS NULL) = (joined_at IS NULL)),
    CHECK ((join_signature IS NULL) = (join_order IS NULL))
);

CREATE INDEX wallet_signers_identity_idx
    ON wallet_signers (signing_key, encryption_key)
    INCLUDE (wallet_id)
    WHERE join_signature IS NOT NULL;
