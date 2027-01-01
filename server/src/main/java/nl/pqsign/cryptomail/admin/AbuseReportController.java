package nl.pqsign.cryptomail.admin;

import java.util.Map;
import java.util.UUID;
import nl.pqsign.cryptomail.security.HmacService;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/** "Report abuse" endpoint (brief sections 5/7). Reporter identity stored only as HMAC when logged in. */
@RestController
public class AbuseReportController {

    public record AbuseReportRequest(UUID messageId, String reason) {}

    private final JdbcTemplate jdbc;
    private final HmacService hmac;

    public AbuseReportController(JdbcTemplate jdbc, HmacService hmac) {
        this.jdbc = jdbc;
        this.hmac = hmac;
    }

    @PostMapping("/api/abuse-reports")
    public Map<String, Object> report(@RequestBody(required = false) AbuseReportRequest body,
            Authentication authentication) {
        String reason = body != null && body.reason() != null && !body.reason().isBlank()
            ? body.reason() : "unspecified";
        String reporterHmac = authentication != null && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken)
            ? hmac.emailHmac(authentication.getName()) : null;
        jdbc.update("INSERT INTO abuse_reports (id, message_id, reporter_email_hmac, reason) VALUES (?,?,?,?)",
            UUID.randomUUID(), body != null ? body.messageId() : null, reporterHmac, reason);
        return Map.of("status", "REPORTED");
    }
}
