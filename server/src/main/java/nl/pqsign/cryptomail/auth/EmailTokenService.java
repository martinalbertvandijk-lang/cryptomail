package nl.pqsign.cryptomail.auth;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;
import nl.pqsign.cryptomail.security.TokenService;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/** Email verification / password reset tokens: 256-bit random, SHA-256 hash stored, single use, expiring. */
@Service
public class EmailTokenService {

    public record EmailToken(UUID id, UUID userId, String purpose) {}

    private final JdbcTemplate jdbc;
    private final TokenService tokens;

    public EmailTokenService(JdbcTemplate jdbc, TokenService tokens) {
        this.jdbc = jdbc;
        this.tokens = tokens;
    }

    public String create(UUID userId, String purpose, long validMinutes) {
        String raw = tokens.generate();
        jdbc.update("INSERT INTO email_tokens (id, user_id, token_hash, purpose, expires_at) VALUES (?,?,?,?,?)",
            UUID.randomUUID(), userId, tokens.hash(raw), purpose,
            Timestamp.from(Instant.now().plus(validMinutes, ChronoUnit.MINUTES)));
        return raw;
    }

    /** Returns the token row only if the presented token matches, is unconsumed and unexpired. */
    public Optional<EmailToken> findValid(String rawToken, String purpose) {
        String hash = tokens.hash(rawToken);
        return jdbc.query("SELECT * FROM email_tokens WHERE token_hash = ? AND purpose = ?", rs -> {
            if (!rs.next()) {
                return Optional.<EmailToken>empty();
            }
            boolean notConsumed = rs.getTimestamp("consumed_at") == null;
            boolean notExpired = rs.getTimestamp("expires_at").toInstant().isAfter(Instant.now());
            boolean constantTimeMatch = tokens.matchesHash(rawToken, rs.getString("token_hash"));
            if (notConsumed && notExpired && constantTimeMatch) {
                return Optional.of(new EmailToken(rs.getObject("id", UUID.class),
                    rs.getObject("user_id", UUID.class), rs.getString("purpose")));
            }
            return Optional.<EmailToken>empty();
        }, hash, purpose);
    }

    public void consume(UUID tokenId) {
        jdbc.update("UPDATE email_tokens SET consumed_at = now() WHERE id = ? AND consumed_at IS NULL", tokenId);
    }
}
