CREATE TABLE signing_requests (
    wallet_id BYTEA NOT NULL REFERENCES wallets(id),
    id BYTEA NOT NULL CHECK (octet_length(id) = 32),
    queue_position BIGINT GENERATED ALWAYS AS IDENTITY,
    digest BYTEA NOT NULL CHECK (octet_length(digest) = 32),
    -- Consent covers the exact JSON string, including whitespace.
    payload TEXT NOT NULL CHECK (octet_length(payload) <= 65536),
    signature BYTEA CHECK (octet_length(signature) = 65),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    signed_at TIMESTAMPTZ,
    PRIMARY KEY (wallet_id, id),
    UNIQUE (wallet_id, queue_position),
    CHECK ((signature IS NULL) = (signed_at IS NULL))
);

CREATE INDEX signing_requests_pending_idx
    ON signing_requests (wallet_id, queue_position) WHERE signature IS NULL;

CREATE TABLE signing_approvals (
    wallet_id BYTEA NOT NULL,
    request_id BYTEA NOT NULL,
    signer_index SMALLINT NOT NULL,
    approval_order SMALLINT NOT NULL CHECK (approval_order BETWEEN 0 AND 15),
    signature BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    PRIMARY KEY (wallet_id, request_id, signer_index),
    UNIQUE (wallet_id, request_id, approval_order),
    FOREIGN KEY (wallet_id, request_id) REFERENCES signing_requests (wallet_id, id),
    FOREIGN KEY (wallet_id, signer_index) REFERENCES wallet_signers (wallet_id, signer_index)
);

CREATE INDEX signing_approvals_signer_idx
    ON signing_approvals (wallet_id, signer_index);