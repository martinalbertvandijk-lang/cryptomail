package nl.pqsign.cryptomail.user;

import java.util.UUID;

/** In-memory account view. The plaintext email exists only transiently (DB stores HMAC + encrypted email). */
public record UserRecord(
    UUID id,
    String email,
    String displayName,
    String passwordHash,
    boolean emailVerified,
    boolean totpEnabled,
    String status,
    boolean isAdmin
) {
    public boolean active() {
        return "ACTIVE".equals(status);
    }
}
