package nl.pqsign.cryptomail.messaging;

import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/** Audit events: metadata only — never content, keys or plaintext addresses (invariant 1). */
@Service
public class AuditService {

    private final JdbcTemplate jdbc;

    public AuditService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** metadataJson must be a constant/internal JSON string built without user content. */
    public void log(String eventType, UUID actorUserId, UUID messageId, String metadataJson) {
        jdbc.update("INSERT INTO audit_log (actor_user_id, event_type, message_id, metadata) VALUES (?,?,?,?::jsonb)",
            actorUserId, eventType, messageId, metadataJson);
    }
}
