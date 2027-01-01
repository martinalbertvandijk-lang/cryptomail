package nl.pqsign.cryptomail.admin;

import jakarta.servlet.http.HttpSession;
import java.util.UUID;
import nl.pqsign.cryptomail.auth.TotpAwareAuthenticationSuccessHandler;
import nl.pqsign.cryptomail.plan.PlanService;
import nl.pqsign.cryptomail.user.UserRepository;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

/** Admin area (brief section 9): metadata and counters only — never message content or plaintext
 *  recipient addresses. Single admin account with TOTP mandatory. */
@Controller
@RequestMapping("/admin")
public class AdminController {

    private final UserRepository users;
    private final JdbcTemplate jdbc;
    private final PlanService plans;

    public AdminController(UserRepository users, JdbcTemplate jdbc, PlanService plans) {
        this.users = users;
        this.jdbc = jdbc;
        this.plans = plans;
    }

    private void requireAdmin(Authentication auth, HttpSession session) {
        var user = auth != null ? users.findByEmail(auth.getName()).orElse(null) : null;
        boolean totpPassed = session != null && Boolean.TRUE.equals(
            session.getAttribute(TotpAwareAuthenticationSuccessHandler.TOTP_PASSED));
        if (user == null || !user.isAdmin() || !user.totpEnabled() || !totpPassed) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "admin TOTP required");
        }
    }

    @GetMapping
    String index(Authentication auth, HttpSession session, Model model) {
        requireAdmin(auth, session);
        model.addAttribute("section", "index");
        model.addAttribute("userCount", jdbc.queryForObject("SELECT count(*) FROM users", Integer.class));
        model.addAttribute("messageCount", jdbc.queryForObject("SELECT count(*) FROM messages", Integer.class));
        model.addAttribute("openReports", jdbc.queryForObject(
            "SELECT count(*) FROM abuse_reports WHERE status = 'OPEN'", Integer.class));
        model.addAttribute("rateLimitHits", jdbc.queryForObject(
            "SELECT coalesce(sum(counter),0) FROM rate_limit_counters", Integer.class));
        return "admin";
    }

    @GetMapping("/users")
    String userList(Authentication auth, HttpSession session, Model model) {
        requireAdmin(auth, session);
        model.addAttribute("section", "users");
        model.addAttribute("users", users.findAll());
        return "admin";
    }

    @PostMapping("/users/{id}/suspend")
    String suspend(Authentication auth, HttpSession session, @PathVariable UUID id) {
        requireAdmin(auth, session);
        users.setStatus(id, "SUSPENDED");
        return "redirect:/admin/users";
    }

    @PostMapping("/users/{id}/unsuspend")
    String unsuspend(Authentication auth, HttpSession session, @PathVariable UUID id) {
        requireAdmin(auth, session);
        users.setStatus(id, "ACTIVE");
        return "redirect:/admin/users";
    }

    @GetMapping("/plans")
    String planList(Authentication auth, HttpSession session, Model model) {
        requireAdmin(auth, session);
        model.addAttribute("section", "plans");
        model.addAttribute("plans", jdbc.query("SELECT * FROM plans ORDER BY code",
            (rs, rowNum) -> rs.getString("code")));
        return "admin";
    }

    @PostMapping("/plans/assign")
    String assignPlan(Authentication auth, HttpSession session, @RequestParam UUID userId,
            @RequestParam String planCode) {
        requireAdmin(auth, session);
        plans.assignPlan(userId, planCode, true); // manual override; payments not implemented
        return "redirect:/admin/plans";
    }

    @GetMapping("/reports")
    String reports(Authentication auth, HttpSession session, Model model) {
        requireAdmin(auth, session);
        model.addAttribute("section", "reports");
        model.addAttribute("reports", jdbc.query("SELECT * FROM abuse_reports ORDER BY created_at DESC",
            (rs, rowNum) -> java.util.Map.of("id", rs.getObject("id"), "reason", rs.getString("reason"),
                "status", rs.getString("status"))));
        return "admin";
    }
}
