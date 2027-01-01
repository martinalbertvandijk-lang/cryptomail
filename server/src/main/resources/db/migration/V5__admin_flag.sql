-- Phase 6: single-admin support. The admin account is bootstrapped from ADMIN_EMAIL
-- (AdminBootstrap) and must have TOTP enabled + passed for /admin/** (brief section 9).
ALTER TABLE users ADD COLUMN is_admin BOOLEAN NOT NULL DEFAULT FALSE;
