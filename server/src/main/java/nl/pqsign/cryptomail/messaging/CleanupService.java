package nl.pqsign.cryptomail.messaging;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Scheduled cleanup (brief section 11): expiry deletes B, ip_log purge after 7 days, token purge. */
@Service
public class CleanupService {

    public record CleanupStats(int messagesExpired, int ipRowsPurged, int accessRequestsExpired) {}

    private final JdbcTemplate jdbc;

    public CleanupService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional
    public CleanupStats runCleanup() {
        // Expiry = deleting key part B (invariant 7).
        int messagesExpired = jdbc.update("UPDATE messages SET status = 'EXPIRED', b_encrypted = NULL "
                + "WHERE status IN ('ACTIVE','SENT') AND expires_at < now()");
        int ipRowsPurged = jdbc.update("DELETE FROM ip_log WHERE created_at < now() - interval '7 days'");
        int accessRequestsExpired = jdbc.update("UPDATE access_requests SET status = 'EXPIRED' "
                + "WHERE status IN ('PENDING','CONFIRMED') AND expires_at < now()");
        return new CleanupStats(messagesExpired, ipRowsPurged, accessRequestsExpired);
    }

    @Scheduled(fixedDelayString = "${app.cleanup.interval-ms:3600000}")
    public void scheduled() {
        runCleanup();
    }
}
