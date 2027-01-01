package nl.pqsign.cryptomail.access;

import java.util.Map;
import java.util.UUID;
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

    public AccessApiController(AccessRequestService service) {
        this.service = service;
    }

    @PostMapping
    public AccessRequestService.AccessResponse request(@RequestBody AccessRequestBody body,
            java.util.Locale locale) {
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
