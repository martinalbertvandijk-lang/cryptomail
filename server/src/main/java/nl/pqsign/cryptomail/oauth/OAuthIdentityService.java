package nl.pqsign.cryptomail.oauth;

import java.util.UUID;
import nl.pqsign.cryptomail.security.HmacService;
import nl.pqsign.cryptomail.user.UserRecord;
import nl.pqsign.cryptomail.user.UserRepository;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.stereotype.Service;

/** Links social identities only by verified email (brief section 7). */
@Service
public class OAuthIdentityService {

    private final UserRepository users;
    private final JdbcTemplate jdbc;

    public OAuthIdentityService(UserRepository users, JdbcTemplate jdbc) {
        this.users = users;
        this.jdbc = jdbc;
    }

    public UserRecord linkOrCreate(String provider, String subject, String email,
            boolean emailVerified, String displayName) {
        if (email == null || !emailVerified) {
            // Provider did not assert a verified email: require our own verification flow first.
            throw new OAuth2AuthenticationException("email_not_verified");
        }
        String normalized = HmacService.normalizeEmail(email);
        UserRecord user = users.findByEmail(normalized)
            .orElseGet(() -> users.createSocial(normalized, displayName));
        jdbc.update("INSERT INTO auth_identities (id, user_id, provider, subject, email_verified) VALUES (?,?,?,?,TRUE) "
                + "ON CONFLICT (provider, subject) DO NOTHING",
            UUID.randomUUID(), user.id(), provider, subject);
        return user;
    }
}
