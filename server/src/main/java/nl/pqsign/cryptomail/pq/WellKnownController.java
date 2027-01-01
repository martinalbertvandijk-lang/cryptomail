package nl.pqsign.cryptomail.pq;

import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Publishes PQ service public keys + fingerprints (brief section 6) for decrypt-page verification. */
@RestController
public class WellKnownController {

    private final PqKeyService pq;

    public WellKnownController(PqKeyService pq) {
        this.pq = pq;
    }

    @GetMapping("/.well-known/cryptomail-keys.json")
    public Map<String, Object> keys() {
        return Map.of("keys", pq.publicKeys().stream()
            .map(k -> Map.of(
                "keyId", k.keyId(),
                "algorithm", k.algorithm(),
                "publicKeyBase64", k.publicKeyBase64(),
                "fingerprint", k.fingerprint()))
            .toList());
    }
}
