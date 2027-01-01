package nl.pqsign.cryptomail.auth;

import com.warrenstrange.googleauth.GoogleAuthenticator;
import com.warrenstrange.googleauth.GoogleAuthenticatorKey;
import com.warrenstrange.googleauth.GoogleAuthenticatorQRGenerator;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import nl.pqsign.cryptomail.security.EnvelopeEncryptionService;
import nl.pqsign.cryptomail.security.HmacService;
import nl.pqsign.cryptomail.user.UserRecord;
import nl.pqsign.cryptomail.user.UserRepository;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/** Optional TOTP 2FA (RFC 6238 via googleauth) + single-use recovery codes stored as HMAC hashes only. */
@Service
public class TotpService {

    public record TotpSetup(String secret, String otpAuthUrl, List<String> recoveryCodes) {}

    private static final String RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

    private final GoogleAuthenticator gauge = new GoogleAuthenticator();
    private final SecureRandom random = new SecureRandom();
    private final JdbcTemplate jdbc;
    private final UserRepository users;
    private final EnvelopeEncryptionService crypto;
    private final HmacService hmac;

    public TotpService(JdbcTemplate jdbc, UserRepository users, EnvelopeEncryptionService crypto, HmacService hmac) {
        this.jdbc = jdbc;
        this.users = users;
        this.crypto = crypto;
        this.hmac = hmac;
    }

    /** Generates a fresh secret + recovery codes. Plaintext recovery codes are returned ONCE. */
    public TotpSetup startSetup(UserRecord user) {
        GoogleAuthenticatorKey key = gauge.createCredentials();
        String secret = key.getKey();
        List<String> recoveryCodes = generateRecoveryCodes();
        List<String> hashes = recoveryCodes.stream().map(hmac::hmac).toList();
        jdbc.update("INSERT INTO totp_secrets (user_id, secret_enc, recovery_code_hashes) VALUES (?,?,?::jsonb) "
                + "ON CONFLICT (user_id) DO UPDATE SET secret_enc = EXCLUDED.secret_enc, recovery_code_hashes = EXCLUDED.recovery_code_hashes",
            user.id(), crypto.encryptString(secret), toJson(hashes));
        return new TotpSetup(secret,
            GoogleAuthenticatorQRGenerator.getOtpAuthURL("Cryptomail", user.email(), key),
            recoveryCodes);
    }

    public boolean confirmEnable(UUID userId, String code) {
        String secret = currentSecret(userId);
        if (secret != null && authorize(secret, code)) {
            users.setTotpEnabled(userId, true);
            return true;
        }
        return false;
    }

    /** Login step: accepts a TOTP code or a single-use recovery code. */
    public boolean verifyCode(UUID userId, String codeOrRecovery) {
        if (codeOrRecovery == null || codeOrRecovery.isBlank()) {
            return false;
        }
        String secret = currentSecret(userId);
        if (secret != null && authorize(secret, codeOrRecovery.trim())) {
            return true;
        }
        return consumeRecoveryCode(userId, codeOrRecovery.trim().toUpperCase().replace(" ", ""));
    }

    public void disable(UUID userId) {
        jdbc.update("DELETE FROM totp_secrets WHERE user_id = ?", userId);
        users.setTotpEnabled(userId, false);
    }

    private boolean authorize(String secret, String code) {
        try {
            return gauge.authorize(secret, Integer.parseInt(code));
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private String currentSecret(UUID userId) {
        return jdbc.query("SELECT secret_enc FROM totp_secrets WHERE user_id = ?",
            rs -> rs.next() ? crypto.decryptString(rs.getBytes(1)) : null, userId);
    }

    private boolean consumeRecoveryCode(UUID userId, String code) {
        List<String> hashes = currentRecoveryHashes(userId);
        String candidate = hmac.hmac(code);
        if (!hashes.contains(candidate)) {
            return false;
        }
        hashes.remove(candidate);
        jdbc.update("UPDATE totp_secrets SET recovery_code_hashes = ?::jsonb WHERE user_id = ?", toJson(hashes), userId);
        return true;
    }

    private List<String> currentRecoveryHashes(UUID userId) {
        String body = jdbc.query("SELECT recovery_code_hashes::text FROM totp_secrets WHERE user_id = ?",
            rs -> rs.next() ? rs.getString(1) : "[]", userId);
        return parseJsonArray(body);
    }

    private List<String> generateRecoveryCodes() {
        List<String> codes = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            StringBuilder code = new StringBuilder();
            for (int j = 0; j < 8; j++) {
                code.append(RECOVERY_ALPHABET.charAt(random.nextInt(RECOVERY_ALPHABET.length())));
            }
            codes.add(code.toString());
        }
        return codes;
    }

    // Recovery hashes are hex strings, so a plain JSON array needs no serializer.
    private static String toJson(List<String> values) {
        return values.isEmpty() ? "[]" : "[\"" + String.join("\",\"", values) + "\"]";
    }

    private static List<String> parseJsonArray(String body) {
        String trimmed = body == null ? "[]" : body.trim();
        if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) {
            return new ArrayList<>();
        }
        String inner = trimmed.substring(1, trimmed.length() - 1).trim();
        if (inner.isEmpty()) {
            return new ArrayList<>();
        }
        // jsonb::text renders elements separated by ", " (with a space) — tolerate both.
        List<String> result = new ArrayList<>();
        for (String element : inner.split("\\s*,\\s*")) {
            result.add(element.replace("\"", "").trim());
        }
        return result;
    }
}
