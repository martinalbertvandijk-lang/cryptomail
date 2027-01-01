package nl.pqsign.cryptomail.access;

import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.UUID;
import nl.pqsign.cryptomail.ratelimit.RateLimitExceededException;
import nl.pqsign.cryptomail.ratelimit.RateLimitService;
import nl.pqsign.cryptomail.security.HmacService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Public recipient endpoints (no recipient account). Called from the local message.html file. */
@RestController
@RequestMapping("/api/access-requests")
public class AccessApiController {

    public record AccessRequestBody(UUID messageId, String email, String clientPublicKey, String matchCode) {}

    private final AccessRequestService service;
    private final RateLimitService rateLimits;
    private final HmacService hmac;
    private final jakarta.servlet.http.HttpServletRequest httpRequest;

    @Value("${app.rate-limit.access-requests-per-minute:30}")
    int accessLimit;

    public AccessApiController(AccessRequestService service, RateLimitService rateLimits, HmacService hmac,
            jakarta.servlet.http.HttpServletRequest httpRequest) {
        this.service = service;
        this.rateLimits = rateLimits;
        this.hmac = hmac;
        this.httpRequest = httpRequest;
    }

    @PostMapping
    public AccessRequestService.AccessResponse request(@RequestBody AccessRequestBody body,
            java.util.Locale locale) {
        // Rate limits per IP, per message and per address-HMAC (brief section 5 step 7).
        String ip = httpRequest.getRemoteAddr();
        boolean allowed = rateLimits.tryAcquire("ip:" + ip + ":access", accessLimit, ChronoUnit.MINUTES).allowed()
            & rateLimits.tryAcquire("message:" + body.messageId() + ":access", accessLimit, ChronoUnit.MINUTES).allowed()
            & rateLimits.tryAcquire("rhmac:" + hmac.emailHmac(body.email()) + ":access", accessLimit, ChronoUnit.MINUTES).allowed();
        if (!allowed) {
            throw new RateLimitExceededException();
        }
        // Identical response whether the message exists for this address or not (invariant 9).
        return service.requestAccess(body.messageId(), body.email(), body.clientPublicKey(),
            body.matchCode(), locale);
    }

    @GetMapping("/{id}/status")
    public Map<String, Object> status(@PathVariable UUID id,
            @RequestHeader("X-Poll-Token") String pollToken) {
        return service.poll(id, pollToken);
    }
}
