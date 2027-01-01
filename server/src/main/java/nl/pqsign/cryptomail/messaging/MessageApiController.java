package nl.pqsign.cryptomail.messaging;

import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import nl.pqsign.cryptomail.pq.PqKeyService;
import nl.pqsign.cryptomail.user.UserRepository;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Sender message API (authenticated). B is the only key material the server ever receives. */
@RestController
@RequestMapping("/api/messages")
public class MessageApiController {

    public record CreateRequest(String messageId, String email, String b, Integer validityDays,
            Boolean hasCode, String kind, Long sizeBytes, String ciphertextSha256) {}

    public record RelayRequest(String email, String fileBase64, UUID smtpProfileId) {}

    private final MessageService messages;
    private final MessageRelayService relay;
    private final PqKeyService pq;
    private final UserRepository users;

    public MessageApiController(MessageService messages, MessageRelayService relay, PqKeyService pq,
            UserRepository users) {
        this.messages = messages;
        this.relay = relay;
        this.pq = pq;
        this.users = users;
    }

    @PostMapping
    public Map<String, Object> create(Authentication authentication, @RequestBody CreateRequest request) {
        UUID senderId = currentUserId(authentication);
        var view = messages.create(senderId, request.messageId(), request.email(), request.b(),
            request.validityDays() != null ? request.validityDays() : 3,
            Boolean.TRUE.equals(request.hasCode()),
            request.kind() != null ? request.kind() : "recipient",
            request.sizeBytes() != null ? request.sizeBytes() : 0,
            request.ciphertextSha256());
        // PQ signature over the ciphertext bundle hash (brief sections 4.6 and 6); fails closed.
        byte[] bundleHash = HexFormat.of().parseHex(request.ciphertextSha256());
        byte[] signature = pq.sign(bundleHash);
        return Map.of(
            "messageId", view.id(),
            "status", view.status(),
            "signature", Base64.getEncoder().encodeToString(signature),
            "keyId", pq.publicKeys().get(0).keyId(),
            "algorithm", "ML-DSA-65");
    }

    @PostMapping("/{id}/relay")
    public Map<String, Object> relay(Authentication authentication, @PathVariable UUID id,
            @RequestBody RelayRequest request) {
        UUID senderId = currentUserId(authentication);
        messages.findForSender(senderId, id).orElseThrow(() -> new IllegalArgumentException("message not found"));
        // message.html bytes exist in memory only for this hand-off (invariant 2).
        relay.relay(senderId, Base64.getDecoder().decode(request.fileBase64()), request.email(),
            request.smtpProfileId());
        messages.markSent(id);
        return Map.of("status", "SENT");
    }

    @GetMapping
    public List<MessageService.MessageView> list(Authentication authentication) {
        return messages.listForSender(currentUserId(authentication));
    }

    @PostMapping("/{id}/revoke")
    public Map<String, Object> revoke(Authentication authentication, @PathVariable UUID id) {
        messages.revoke(currentUserId(authentication), id);
        return Map.of("status", "REVOKED");
    }

    private UUID currentUserId(Authentication authentication) {
        return users.findByEmail(authentication.getName()).orElseThrow().id();
    }
}
