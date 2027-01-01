package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.UUID;
import nl.pqsign.cryptomail.security.EnvelopeEncryptionService;
import nl.pqsign.cryptomail.smtp.SmtpException;
import nl.pqsign.cryptomail.smtp.SmtpProfileService;
import nl.pqsign.cryptomail.smtp.SmtpProfileService.SmtpProfileView;
import nl.pqsign.cryptomail.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

@SpringBootTest(properties = "app.smtp.allow-plaintext-dev=true") // test-only escape hatch (decision D14)
class SmtpProfileTest extends PostgresTestBase {

    @Autowired
    SmtpProfileService profiles;

    @Autowired
    UserRepository users;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    EnvelopeEncryptionService crypto;

    private UUID user() {
        return users.create("smtp-" + UUID.randomUUID() + "@example.com", null, "hash-unused").id();
    }

    @Test
    void productionValidationRequiresTlsPorts() {
        assertThatThrownBy(() -> SmtpProfileService.validate("smtp.example.com", 25, "NONE", false))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SmtpProfileService.validate("smtp.example.com", 587, "IMPLICIT_TLS", false))
            .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SmtpProfileService.validate("smtp.example.com", 465, "STARTTLS", false))
            .isInstanceOf(IllegalArgumentException.class);
        SmtpProfileService.validate("smtp.example.com", 587, "STARTTLS", false);
        SmtpProfileService.validate("smtp.example.com", 465, "IMPLICIT_TLS", false);
        SmtpProfileService.validate("localhost", 25, "NONE", true); // dev only
    }

    @Test
    void passwordIsEncryptedAtRestAndNeverReturned() {
        UUID user = user();
        SmtpProfileView view = profiles.save(user, null, "localhost", 25, "NONE",
            "smtp-user", "super-secret-password", "from@example.com");
        assertThat(view.hasPassword()).isTrue();

        byte[] stored = jdbc.queryForObject("SELECT password_enc FROM smtp_profiles WHERE id = ?",
            byte[].class, view.id());
        assertThat(new String(stored, java.nio.charset.StandardCharsets.UTF_8))
            .doesNotContain("super-secret-password");
        assertThat(crypto.decryptString(stored)).isEqualTo("super-secret-password");
    }

    @Test
    void testEmailIsDeliveredThroughProfile() throws Exception {
        UUID user = user();
        int greenMailPort = GREEN_MAIL.getSmtp().getPort();
        SmtpProfileView view = profiles.save(user, null, "127.0.0.1", greenMailPort, "NONE",
            null, null, "from@example.com");

        profiles.sendTestEmail(user, view.id(), "recipient@example.com");
        assertThat(lastEmailTo("recipient@example.com")).isNotNull();
    }

    @Test
    void failedTestEmailDoesNotLeakCredentials() throws Exception {
        UUID user = user();
        int closedPort;
        try (var socket = new java.net.ServerSocket(0)) {
            closedPort = socket.getLocalPort();
        }
        SmtpProfileView view = profiles.save(user, null, "127.0.0.1", closedPort, "NONE",
            "smtp-user", "super-secret-password", "from@example.com");

        assertThatThrownBy(() -> profiles.sendTestEmail(user, view.id(), "recipient@example.com"))
            .isInstanceOf(SmtpException.class)
            .hasMessageNotContaining("super-secret-password")
            .hasMessageNotContaining("smtp-user");
    }
}
