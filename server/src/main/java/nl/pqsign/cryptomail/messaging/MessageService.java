package nl.pqsign.cryptomail.messaging;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import nl.pqsign.cryptomail.security.EnvelopeEncryptionService;
import nl.pqsign.cryptomail.security.HmacService;
import nl.pqsign.cryptomail.usage.UsageService;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Messages: recipient stored only as HMAC-SHA256; key part B envelope-encrypted;
 * revoke/expiry = deleting B (invariants 3 and 7). Plan limits enforced via UsageService.
 */
@Service
public class MessageService {

    public record MessageRecord(UUID id, UUID senderId, String kind, String recipientHmac, byte[] bEncrypted,
            String status, Instant expiresAt, Integer maxReleases, int releaseCount, Instant createdAt,
            boolean hasCode) {}

    public record MessageView(UUID id, String kind, String status, int releaseCount, Integer maxReleases,
            Instant expiresAt, Instant createdAt, boolean hasCode) {}

    private final JdbcTemplate jdbc;
    private final HmacService hmac;
    private final EnvelopeEncryptionService crypto;
    private final UsageService usage;

    public MessageService(JdbcTemplate jdbc, HmacService hmac, EnvelopeEncryptionService crypto,
            UsageService usage) {
        this.jdbc = jdbc;
        this.hmac = hmac;
        this.crypto = crypto;
        this.usage = usage;
    }

    @Transactional
    public MessageView create(UUID senderId, String messageId, String recipientEmail, String bBase64,
            int validityDays, boolean hasCode, String kind, long sizeBytes, String ciphertextSha256) {
        usage.reserveMessage(senderId, sizeBytes, validityDays); // server-side plan limits
        jdbc.update("INSERT INTO messages (id, sender_id, kind, recipient_hmac, b_encrypted, algorithm_version, "
                + "has_code, size_bytes, ciphertext_sha256, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            UUID.fromString(messageId), senderId, kind, hmac.emailHmac(recipientEmail),
            crypto.encrypt(Base64.getDecoder().decode(bBase64)), "cryptomail/v1", hasCode, sizeBytes,
            ciphertextSha256, Timestamp.from(Instant.now().plus(validityDays, ChronoUnit.DAYS)));
        return findForSender(senderId, UUID.fromString(messageId)).orElseThrow();
    }

    public Optional<MessageRecord> findActiveByRecipient(UUID messageId, String recipientEmail) {
        return jdbc.query("SELECT * FROM messages WHERE id = ? AND recipient_hmac = ? "
                + "AND status = 'ACTIVE' AND expires_at > now()",
            this::map, messageId, hmac.emailHmac(recipientEmail)).stream().findFirst();
    }

    public Optional<MessageRecord> findById(UUID id) {
        return jdbc.query("SELECT * FROM messages WHERE id = ?", this::map, id).stream().findFirst();
    }

    public Optional<MessageView> findForSender(UUID userId, UUID id) {
        return jdbc.query("SELECT * FROM messages WHERE id = ? AND sender_id = ?", this::mapView, id, userId)
            .stream().findFirst();
    }

    public List<MessageView> listForSender(UUID userId) {
        return jdbc.query("SELECT * FROM messages WHERE sender_id = ? ORDER BY created_at DESC",
            this::mapView, userId);
    }

    /** Revoke = delete key part B (invariant 7). */
    @Transactional
    public void revoke(UUID userId, UUID messageId) {
        int updated = jdbc.update("UPDATE messages SET b_encrypted = NULL, status = 'REVOKED' "
                + "WHERE id = ? AND sender_id = ? AND status IN ('ACTIVE','SENT')", messageId, userId);
        if (updated == 0) {
            throw new IllegalArgumentException("message not found");
        }
    }

    @Transactional
    public void markSent(UUID messageId) {
        jdbc.update("UPDATE messages SET status = 'SENT' WHERE id = ? AND status = 'ACTIVE'", messageId);
    }

    @Transactional
    public void markReleased(UUID messageId) {
        jdbc.update("UPDATE messages SET release_count = release_count + 1 WHERE id = ?", messageId);
    }

    private MessageRecord map(java.sql.ResultSet rs, int rowNum) throws java.sql.SQLException {
        int maxReleases = rs.getInt("max_releases");
        return new MessageRecord(
            rs.getObject("id", UUID.class), rs.getObject("sender_id", UUID.class), rs.getString("kind"),
            rs.getString("recipient_hmac"), rs.getBytes("b_encrypted"), rs.getString("status"),
            rs.getTimestamp("expires_at").toInstant(), rs.wasNull() ? null : maxReleases,
            rs.getInt("release_count"), rs.getTimestamp("created_at").toInstant(), rs.getBoolean("has_code"));
    }

    private MessageView mapView(java.sql.ResultSet rs, int rowNum) throws java.sql.SQLException {
        int maxReleases = rs.getInt("max_releases");
        return new MessageView(
            rs.getObject("id", UUID.class), rs.getString("kind"), rs.getString("status"),
            rs.getInt("release_count"), rs.wasNull() ? null : maxReleases,
            rs.getTimestamp("expires_at").toInstant(), rs.getTimestamp("created_at").toInstant(),
            rs.getBoolean("has_code"));
    }
}
