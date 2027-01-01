package nl.pqsign.cryptomail.usage;

import java.time.YearMonth;
import java.util.UUID;
import nl.pqsign.cryptomail.plan.PlanService;
import nl.pqsign.cryptomail.plan.PlanService.PlanEntitlements;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Usage counters per user per month; all limits enforced server-side in PostgreSQL. */
@Service
public class UsageService {

    public record Usage(int messages, long attachmentBytes, int releases, int smtpFailures) {}

    private final JdbcTemplate jdbc;
    private final PlanService plans;

    public UsageService(JdbcTemplate jdbc, PlanService plans) {
        this.jdbc = jdbc;
        this.plans = plans;
    }

    public Usage usage(UUID userId) {
        return jdbc.query("SELECT * FROM usage_counters WHERE user_id = ? AND period = ?",
            (rs, rowNum) -> new Usage(rs.getInt("messages"), rs.getLong("attachment_bytes"),
                rs.getInt("releases"), rs.getInt("smtp_failures")),
            userId, YearMonth.now().toString()).stream().findFirst().orElse(new Usage(0, 0, 0, 0));
    }

    /** Reserves message quota. Locking the user row serializes concurrent counter updates. */
    @Transactional
    public void reserveMessage(UUID userId, long attachmentBytes, int validityDays) {
        PlanEntitlements plan = plans.entitlementsFor(userId);
        jdbc.queryForObject("SELECT id FROM users WHERE id = ? FOR UPDATE", String.class, userId);
        Usage current = usage(userId);
        if (plan.messagesPerMonth() != null && current.messages() >= plan.messagesPerMonth()) {
            throw new LimitExceededException(LimitExceededException.Reason.MESSAGES_PER_MONTH);
        }
        if (attachmentBytes > plan.maxAttachmentBytes()) {
            throw new LimitExceededException(LimitExceededException.Reason.ATTACHMENT_SIZE);
        }
        if (plan.maxValidityDays() != null && validityDays > plan.maxValidityDays()) {
            throw new LimitExceededException(LimitExceededException.Reason.VALIDITY);
        }
        String period = YearMonth.now().toString();
        jdbc.update("INSERT INTO usage_counters (user_id, period, messages, attachment_bytes) VALUES (?,?,1,?) "
                + "ON CONFLICT (user_id, period) DO UPDATE SET "
                + "messages = usage_counters.messages + 1, "
                + "attachment_bytes = usage_counters.attachment_bytes + EXCLUDED.attachment_bytes",
            userId, period, attachmentBytes);
    }

    @Transactional
    public void recordRelease(UUID userId) {
        increment(userId, "releases");
    }

    @Transactional
    public void recordSmtpFailure(UUID userId) {
        increment(userId, "smtp_failures");
    }

    private void increment(UUID userId, String column) {
        // Column names are fixed internal constants, never user input.
        String period = YearMonth.now().toString();
        jdbc.update("INSERT INTO usage_counters (user_id, period) VALUES (?,?) ON CONFLICT DO NOTHING", userId, period);
        jdbc.update("UPDATE usage_counters SET " + column + " = " + column + " + 1 WHERE user_id = ? AND period = ?",
            userId, period);
    }
}
