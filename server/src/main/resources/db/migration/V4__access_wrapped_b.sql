-- Phase 4/5: store the wrapped key part B for the polling tab after confirmation.
-- wrapped_b is encrypted to the recipient tab's ephemeral hybrid KEM public key,
-- so it is safe to persist; the plaintext B is never stored here.
ALTER TABLE access_requests ADD COLUMN wrapped_b BYTEA;
