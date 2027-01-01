package nl.pqsign.cryptomail.usage;

import java.time.LocalDate;
import java.util.List;
import java.util.UUID;
import nl.pqsign.cryptomail.plan.PlanService;
import nl.pqsign.cryptomail.user.UserRepository;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/** Per-user statistics (brief section 9): consumption vs plan limits + self-hosted SVG chart
 *  (no external CDN, no third-party scripts). */
@Controller
public class UsageStatsController {

    public record DailyPoint(LocalDate day, int messages, int releases) {}

    private final UsageService usage;
    private final PlanService plans;
    private final UserRepository users;
    private final JdbcTemplate jdbc;

    public UsageStatsController(UsageService usage, PlanService plans, UserRepository users, JdbcTemplate jdbc) {
        this.usage = usage;
        this.plans = plans;
        this.users = users;
        this.jdbc = jdbc;
    }

    @GetMapping("/usage")
    String usagePage(Authentication authentication, Model model) {
        UUID userId = users.findByEmail(authentication.getName()).orElseThrow().id();
        model.addAttribute("usage", usage.usage(userId));
        model.addAttribute("plan", plans.entitlementsFor(userId));
        model.addAttribute("expired", count(userId, "EXPIRED"));
        model.addAttribute("revoked", count(userId, "REVOKED"));
        List<DailyPoint> daily = jdbc.query("SELECT day, messages, releases FROM daily_stats "
                + "WHERE user_id = ? ORDER BY day LIMIT 30",
            (rs, rowNum) -> new DailyPoint(rs.getObject("day", LocalDate.class),
                rs.getInt("messages"), rs.getInt("releases")), userId);
        model.addAttribute("daily", daily);
        model.addAttribute("chartPoints", chartPoints(daily));
        return "usage";
    }

    private int count(UUID userId, String status) {
        Integer count = jdbc.queryForObject("SELECT count(*) FROM messages WHERE sender_id = ? AND status = ?",
            Integer.class, userId, status);
        return count != null ? count : 0;
    }

    /** Self-hosted chart: SVG polyline points, scaled to the max daily value. */
    static String chartPoints(List<DailyPoint> daily) {
        if (daily.isEmpty()) {
            return "";
        }
        int max = daily.stream().mapToInt(p -> Math.max(p.messages(), p.releases())).max().orElse(1);
        max = Math.max(max, 1);
        StringBuilder points = new StringBuilder();
        for (int i = 0; i < daily.size(); i++) {
            DailyPoint p = daily.get(i);
            double x = daily.size() == 1 ? 300 : i * 600.0 / (daily.size() - 1);
            double y = 100 - (p.messages() * 90.0 / max);
            if (i > 0) {
                points.append(' ');
            }
            points.append(String.format(java.util.Locale.ROOT, "%.1f,%.1f", x, y));
        }
        return points.toString();
    }
}
