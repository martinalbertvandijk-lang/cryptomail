package nl.pqsign.cryptomail.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.text.Normalizer;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/** HMAC-SHA256 with a server-side pepper (invariant 3/10). Pepper comes from env, never logged. */
@Service
public class HmacService {

    private final String pepper;

    public HmacService(@Value("${app.security.hmac-pepper:}") String pepper) {
        this.pepper = pepper;
    }

    /** Normalize an email address: trim, lowercase, NFKC (brief section 4). */
    public static String normalizeEmail(String email) {
        if (email == null) {
            throw new IllegalArgumentException("email required");
        }
        return Normalizer.normalize(email.trim(), Normalizer.Form.NFKC).toLowerCase(java.util.Locale.ROOT);
    }

    public String hmac(String value) {
        if (pepper == null || pepper.isBlank()) {
            throw new IllegalStateException("HMAC_PEPPER is not configured");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(pepper.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] digest = mac.doFinal(value.getBytes(StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(digest);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC unavailable", e);
        }
    }

    public String emailHmac(String email) {
        return hmac(normalizeEmail(email));
    }
}
