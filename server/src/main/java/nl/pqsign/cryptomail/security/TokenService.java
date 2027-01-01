package nl.pqsign.cryptomail.security;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import org.springframework.stereotype.Service;

/** 256-bit random tokens; only SHA-256 hashes are persisted; constant-time comparison (invariant 4). */
@Service
public class TokenService {

    private final SecureRandom random = new SecureRandom();

    public String generate() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    public String hash(String token) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(token.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Constant-time comparison of a presented token against its stored hash. */
    public boolean matchesHash(String token, String storedHashHex) {
        return MessageDigest.isEqual(hash(token).getBytes(java.nio.charset.StandardCharsets.UTF_8),
            storedHashHex.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
}
