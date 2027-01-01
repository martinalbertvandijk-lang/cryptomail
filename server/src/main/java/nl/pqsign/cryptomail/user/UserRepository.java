package nl.pqsign.cryptomail.user;

import java.util.Optional;
import java.util.UUID;
import nl.pqsign.cryptomail.security.EnvelopeEncryptionService;
import nl.pqsign.cryptomail.security.HmacService;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class UserRepository {

    private final JdbcTemplate jdbc;
    private final HmacService hmac;
    private final EnvelopeEncryptionService crypto;

    public UserRepository(JdbcTemplate jdbc, HmacService hmac, EnvelopeEncryptionService crypto) {
        this.jdbc = jdbc;
        this.hmac = hmac;
        this.crypto = crypto;
    }

    public Optional<UserRecord> findByEmail(String email) {
        return jdbc.query("SELECT * FROM users WHERE email_hmac = ?", this::map, hmac.emailHmac(email))
            .stream().findFirst();
    }

    public Optional<UserRecord> findById(UUID id) {
        return jdbc.query("SELECT * FROM users WHERE id = ?", this::map, id).stream().findFirst();
    }

    public boolean existsByEmail(String email) {
        Integer count = jdbc.queryForObject("SELECT count(*) FROM users WHERE email_hmac = ?",
            Integer.class, hmac.emailHmac(email));
        return count != null && count > 0;
    }

    public UserRecord create(String email, String displayName, String passwordHash) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO users (id, email_hmac, email_enc, display_name, password_hash) VALUES (?,?,?,?,?)",
            id, hmac.emailHmac(email), crypto.encryptString(email), displayName, passwordHash);
        return findById(id).orElseThrow();
    }

    /** Social sign-up: verified email, no password (social-only accounts cannot password-login). */
    public UserRecord createSocial(String email, String displayName) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO users (id, email_hmac, email_enc, display_name, password_hash, email_verified) VALUES (?,?,?,?,?,TRUE)",
            id, hmac.emailHmac(email), crypto.encryptString(email), displayName, null);
        return findById(id).orElseThrow();
    }

    public void markEmailVerified(UUID id) {
        jdbc.update("UPDATE users SET email_verified = TRUE, updated_at = now() WHERE id = ?", id);
    }

    public void updatePassword(UUID id, String passwordHash) {
        jdbc.update("UPDATE users SET password_hash = ?, updated_at = now() WHERE id = ?", passwordHash, id);
    }

    public void setTotpEnabled(UUID id, boolean enabled) {
        jdbc.update("UPDATE users SET totp_enabled = ?, updated_at = now() WHERE id = ?", enabled, id);
    }

    public void setStatus(UUID id, String status) {
        jdbc.update("UPDATE users SET status = ?, updated_at = now() WHERE id = ?", status, id);
    }

    public void setAdmin(UUID id, boolean admin) {
        jdbc.update("UPDATE users SET is_admin = ?, updated_at = now() WHERE id = ?", admin, id);
    }

    public java.util.List<UserRecord> findAll() {
        return jdbc.query("SELECT * FROM users ORDER BY created_at", this::map);
    }

    private UserRecord map(java.sql.ResultSet rs, int rowNum) throws java.sql.SQLException {
        return new UserRecord(
            rs.getObject("id", UUID.class),
            crypto.decryptString(rs.getBytes("email_enc")),
            rs.getString("display_name"),
            rs.getString("password_hash"),
            rs.getBoolean("email_verified"),
            rs.getBoolean("totp_enabled"),
            rs.getString("status"),
            rs.getBoolean("is_admin"));
    }
}
