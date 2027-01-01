package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import nl.pqsign.cryptomail.oauth.OAuthIdentityService;
import nl.pqsign.cryptomail.security.PasswordService;
import nl.pqsign.cryptomail.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;

@SpringBootTest
class OAuthIdentityServiceTest extends PostgresTestBase {

    @Autowired
    OAuthIdentityService identities;

    @Autowired
    UserRepository users;

    @Autowired
    JdbcTemplate jdbc;

    @Test
    void unverifiedProviderEmailIsRejected() {
        assertThatThrownBy(() -> identities.linkOrCreate("google", "sub-x", "unverified@example.com", false, null))
            .isInstanceOf(OAuth2AuthenticationException.class);
        assertThat(users.findByEmail("unverified@example.com")).isEmpty();
    }

    @Test
    void verifiedEmailCreatesVerifiedSocialUserAndLinksIdentity() {
        var user = identities.linkOrCreate("google", "sub-1", "OAuth@Example.com", true, "OAuth User");
        assertThat(user.emailVerified()).isTrue();
        assertThat(user.passwordHash()).isNull(); // social-only: no password login

        Integer links = jdbc.queryForObject(
            "SELECT count(*) FROM auth_identities WHERE provider = 'google' AND subject = 'sub-1'", Integer.class);
        assertThat(links).isEqualTo(1);

        // Second sign-in with the same identity reuses the account, no duplicate identity row.
        var again = identities.linkOrCreate("google", "sub-1", "oauth@example.com", true, null);
        assertThat(again.id()).isEqualTo(user.id());
        Integer linksAfter = jdbc.queryForObject(
            "SELECT count(*) FROM auth_identities WHERE provider = 'google' AND subject = 'sub-1'", Integer.class);
        assertThat(linksAfter).isEqualTo(1);
    }

    @Test
    void existingAccountIsLinkedOnlyByVerifiedEmail() {
        var existing = users.create("link@example.com", "Link",
            new PasswordService("test-password-pepper").hash("correct-horse-123"));
        users.markEmailVerified(existing.id());

        var linked = identities.linkOrCreate("facebook", "fb-1", "link@example.com", true, null);
        assertThat(linked.id()).isEqualTo(existing.id());
    }
}
