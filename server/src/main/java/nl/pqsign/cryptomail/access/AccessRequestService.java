package nl.pqsign.cryptomail.access;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import nl.pqsign.cryptomail.mail.SystemMailService;
import nl.pqsign.cryptomail.messaging.AuditService;
import nl.pqsign.cryptomail.messaging.MessageService;
import nl.pqsign.cryptomail.messaging.MessageService.MessageRecord;
import nl.pqsign.cryptomail.pq.PqKeyService;
import nl.pqsign.cryptomail.security.EnvelopeEncryptionService;
import nl.pqsign.cryptomail.security.HmacService;
import nl.pqsign.cryptomail.security.TokenService;
import nl.pqsign.cryptomail.usage.UsageService;
import nl.pqsign.cryptomail.user.UserRepository;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Recipient access flow (brief section 5): one-time email link + number matching.
 * Anti-enumeration (invariant 9): the request endpoint returns an identical response shape for
 * existing and non-existing messages; polling unknown ids returns the same PENDING shape.
 * Tokens are 256-bit random, stored as SHA-256 hashes, single use, 15-minute validity.
 */
@Service
public class AccessRequestService {

    public record AccessResponse(String requestId, String pollToken, String status) {}
    public record ConfirmPageModel(String senderName, Instant sentAt) {}

    private record AccessRow(UUID id, UUID messageId, String clientPublicKey, String matchCodeHash,
            int attempts) {}

    private static final int MAX_ATTEMPTS = 5;

    private final JdbcTemplate jdbc;
    private final TokenService tokens;
    private final HmacService hmac;
    private final EnvelopeEncryptionService crypto;
    private final MessageService messages;
    private final UserRepository users;
    private final SystemMailService mail;
    private final PqKeyService pq;
    private final UsageService usage;
    private final AuditService audit;

    public AccessRequestService(JdbcTemplate jdbc, TokenService tokens, HmacService hmac,
            EnvelopeEncryptionService crypto, MessageService messages, UserRepository users,
            SystemMailService mail, PqKeyService pq, UsageService usage, AuditService audit) {
        this.jdbc = jdbc;
        this.tokens = tokens;
        this.hmac = hmac;
        this.crypto = crypto;
        this.messages = messages;
        this.users = users;
        this.mail = mail;
        this.pq = pq;
        this.usage = usage;
        this.audit = audit;
    }

    @Transactional
    public AccessResponse requestAccess(UUID messageId, String recipientEmail, String clientPublicKey,
            String matchCode, java.util.Locale locale) {
        Optional<MessageRecord> message = messages.findActiveByRecipient(messageId, recipientEmail);
        if (message.isEmpty()) {
            // Identical response; nothing stored and no email sent (invariant 9).
            return new AccessResponse(UUID.randomUUID().toString(), tokens.generate(), "PENDING");
        }
        String loginToken = tokens.generate();
        String pollToken = tokens.generate();
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO access_requests (id, message_id, token_hash, poll_token_hash, "
                + "client_public_key, match_code_hash, expires_at) VALUES (?,?,?,?,?,?,?)",
            id, messageId, tokens.hash(loginToken), tokens.hash(pollToken), clientPublicKey,
            hmac.hmac(matchCode), Timestamp.from(Instant.now().plus(15, ChronoUnit.MINUTES)));
        var sender = users.findById(message.get().senderId()).orElseThrow();
        mail.sendAccessEmail(recipientEmail, loginToken, sender.displayName(), locale);
        return new AccessResponse(id.toString(), pollToken, "PENDING");
    }

    public Map<String, Object> poll(UUID requestId, String pollToken) {
        return jdbc.query("SELECT * FROM access_requests WHERE id = ?", rs -> {
            if (!rs.next()) {
                return Map.<String, Object>of("status", "PENDING"); // identical shape, no enumeration
            }
            if (!tokens.matchesHash(pollToken, rs.getString("poll_token_hash"))) {
                return Map.of("status", "PENDING");
            }
            String status = rs.getString("status");
            byte[] wrapped = rs.getBytes("wrapped_b");
            if ("RELEASED".equals(status) && wrapped != null) {
                return Map.of("status", "RELEASED",
                    "wrappedB", parseWrappedJson(new String(wrapped, StandardCharsets.UTF_8)),
                    "kemAlgorithm", "ML-KEM-768+X25519");
            }
            if ("EXPIRED".equals(status) || "CANCELLED".equals(status)) {
                return Map.of("status", "EXPIRED");
            }
            return Map.of("status", "PENDING");
        }, requestId);
    }

    /** Confirmation page data. GET never consumes the token (mail-scanner safe). */
    public Optional<ConfirmPageModel> confirmPage(String loginToken) {
        return jdbc.query("SELECT u.display_name, m.created_at FROM access_requests a "
                + "JOIN messages m ON m.id = a.message_id JOIN users u ON u.id = m.sender_id "
                + "WHERE a.token_hash = ? AND a.expires_at > now() AND a.status = 'PENDING'",
            rs -> {
                if (!rs.next()) {
                    return Optional.<ConfirmPageModel>empty();
                }
                return Optional.of(new ConfirmPageModel(rs.getString("display_name"),
                    rs.getTimestamp("created_at").toInstant()));
            }, tokens.hash(loginToken));
    }

    /** POST consumes the token: number matching, then hybrid-KEM wrap of key part B for the polling tab. */
    @Transactional
    public void confirm(String loginToken, String matchCode) {
        AccessRow row = jdbc.query("SELECT * FROM access_requests WHERE token_hash = ? "
                + "AND expires_at > now() AND status = 'PENDING'", this::mapRow, tokens.hash(loginToken))
            .stream().findFirst()
            .orElseThrow(() -> new AccessException("This link is invalid or has expired."));
        if (row.attempts >= MAX_ATTEMPTS) {
            jdbc.update("UPDATE access_requests SET status = 'CANCELLED' WHERE id = ?", row.id());
            throw new AccessException("Too many attempts. Request a new link.");
        }
        String presented = hmac.hmac(matchCode == null ? "" : matchCode);
        if (!MessageDigest.isEqual(presented.getBytes(StandardCharsets.UTF_8),
            row.matchCodeHash().getBytes(StandardCharsets.UTF_8))) {
            jdbc.update("UPDATE access_requests SET attempts = attempts + 1 WHERE id = ?", row.id());
            throw new AccessException("Wrong match code. Try again.");
        }

        MessageRecord message = messages.findById(row.messageId())
            .orElseThrow(() -> new AccessException("This message is no longer available."));
        if (!"ACTIVE".equals(message.status()) || message.expiresAt().isBefore(Instant.now())
            || message.bEncrypted() == null) {
            throw new AccessException("This message is no longer available.");
        }

        byte[] b = crypto.decrypt(message.bEncrypted());
        PqKeyService.WrappedKey wrapped = pq.kemWrap(row.clientPublicKey(), b); // fail closed when PQ is down
        String wrappedJson = toJson(wrapped);
        jdbc.update("UPDATE access_requests SET status = 'RELEASED', wrapped_b = ?, confirmed_at = now(), "
                + "released_at = now() WHERE id = ?", wrappedJson.getBytes(StandardCharsets.UTF_8), row.id());
        messages.markReleased(row.messageId());
        usage.recordRelease(message.senderId());
        audit.log("key.released", message.senderId(), row.messageId(), "{}");
    }

    private AccessRow mapRow(java.sql.ResultSet rs, int rowNum) throws java.sql.SQLException {
        return new AccessRow(rs.getObject("id", UUID.class), rs.getObject("message_id", UUID.class),
            rs.getString("client_public_key"), rs.getString("match_code_hash"), rs.getInt("attempts"));
    }

    private static Map<String, String> parseWrappedJson(String json) {
        Map<String, String> fields = new java.util.LinkedHashMap<>();
        for (String name : new String[]{"kemAlgorithm", "kemCiphertext", "ephemeralPublicKey", "nonce", "ciphertext"}) {
            java.util.regex.Matcher matcher = java.util.regex.Pattern
                .compile("\"" + name + "\":\"([^\"]*)\"").matcher(json);
            if (matcher.find()) {
                fields.put(name, matcher.group(1));
            }
        }
        return fields;
    }

    private static String toJson(PqKeyService.WrappedKey wrapped) {
        // All values are base64 or fixed algorithm ids — safe to serialize without a JSON library.
        return "{\"kemAlgorithm\":\"" + wrapped.kemAlgorithm() + "\","
            + "\"kemCiphertext\":\"" + wrapped.kemCiphertext() + "\","
            + "\"ephemeralPublicKey\":\"" + wrapped.ephemeralPublicKey() + "\","
            + "\"nonce\":\"" + wrapped.nonce() + "\","
            + "\"ciphertext\":\"" + wrapped.ciphertext() + "\"}";
    }
}
