-- OAuth state for an http instance that authenticates to its remote server
-- with an OAuth 2.1 grant (the hub acting as an OAuth *client*).
--
-- One sealed JSON record per instance, encrypted with the same
-- XChaCha20-Poly1305 SecretBox as instance_secrets (nonce + ciphertext). It
-- holds the client the hub authorizes as (a pre-registered client ID, the hub's
-- Client ID Metadata Document URL, or a dynamically registered client, with its
-- secret when the server issued one), the tokens, and the URL the grant was
-- issued for. Nothing in it is ever rendered back to the UI or returned by a
-- tool; only derived metadata (method, issuer, scopes, expiry) is.

CREATE TABLE instance_oauth (
    instance_id TEXT PRIMARY KEY REFERENCES user_server_instances(id) ON DELETE CASCADE,
    nonce       BLOB NOT NULL,
    ciphertext  BLOB NOT NULL,
    updated_at  INTEGER NOT NULL
);
