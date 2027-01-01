package nl.pqsign.cryptomail.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/** Argon2id with per-user salt (encoded by the encoder) + server pepper (invariant 5). */
@Service
public class PasswordService implements PasswordEncoder {

    private final Argon2PasswordEncoder delegate = new Argon2PasswordEncoder(16, 32, 2, 65_536, 1);
    private final String pepper;

    public PasswordService(@Value("${app.security.password-pepper:}") String pepper) {
        this.pepper = pepper;
    }

    private String peppered(CharSequence rawPassword) {
        if (pepper == null || pepper.isBlank()) {
            throw new IllegalStateException("PASSWORD_PEPPER is not configured");
        }
        return rawPassword + pepper;
    }

    @Override
    public String encode(CharSequence rawPassword) {
        return delegate.encode(peppered(rawPassword));
    }

    /** Registration password policy: at least 12 characters (decision D12). */
    public String hash(CharSequence rawPassword) {
        if (rawPassword == null || rawPassword.length() < 12) {
            throw new IllegalArgumentException("password must be at least 12 characters");
        }
        return encode(rawPassword);
    }

    @Override
    public boolean matches(CharSequence rawPassword, String encodedHash) {
        if (rawPassword == null || encodedHash == null) {
            return false;
        }
        try {
            return delegate.matches(peppered(rawPassword), encodedHash);
        } catch (RuntimeException e) {
            return false; // includes social-only accounts without a password hash
        }
    }
}
