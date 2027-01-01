package nl.pqsign.cryptomail.plan;

import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/** Plans and entitlements, configurable in DB tables (brief section 8) — never hardcoded limits. */
@Service
public class PlanService {

    public record PlanEntitlements(String planCode, Integer messagesPerMonth, Long maxAttachmentBytes,
            Integer maxValidityDays) {}

    private final JdbcTemplate jdbc;

    public PlanService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** Current active plan for a user; defaults to FREE when there is no subscription. */
    public PlanEntitlements entitlementsFor(UUID userId) {
        return jdbc.query("SELECT p.* FROM subscriptions s JOIN plans p ON p.code = s.plan_code "
                + "WHERE s.user_id = ? AND s.status = 'ACTIVE' ORDER BY s.created_at DESC LIMIT 1",
            this::mapPlan, userId).stream().findFirst().orElseGet(() -> planByCode("FREE").orElseThrow());
    }

    public Optional<PlanEntitlements> planByCode(String code) {
        return jdbc.query("SELECT * FROM plans WHERE code = ?", this::mapPlan, code).stream().findFirst();
    }

    /** Manual admin assignment (payments are not implemented — brief section 8). */
    public void assignPlan(UUID userId, String planCode, boolean override) {
        planByCode(planCode).orElseThrow(() -> new IllegalArgumentException("unknown plan"));
        jdbc.update("INSERT INTO subscriptions (id, user_id, plan_code, is_override) VALUES (?,?,?,?)",
            UUID.randomUUID(), userId, planCode, override);
    }

    private PlanEntitlements mapPlan(java.sql.ResultSet rs, int rowNum) throws java.sql.SQLException {
        int messages = rs.getInt("messages_per_month");
        int validity = rs.getInt("max_validity_days");
        return new PlanEntitlements(
            rs.getString("code"),
            rs.wasNull() ? null : messages,
            rs.getLong("max_attachment_bytes"),
            rs.wasNull() ? null : validity);
    }
}
