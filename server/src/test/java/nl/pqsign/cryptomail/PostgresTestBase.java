package nl.pqsign.cryptomail;

import com.icegreen.greenmail.util.GreenMail;
import com.icegreen.greenmail.util.ServerSetup;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;

public abstract class PostgresTestBase {

    // Started once per test JVM and never stopped by the extension: cached Spring contexts in
    // other test classes keep pointing at this container's JDBC URL.
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16")
        .withDatabaseName("cryptomail")
        .withUsername("cryptomail")
        .withPassword("test-only-password");

    static {
        POSTGRES.start();
    }

    /** GreenMail SMTP sink on a random port; captures mail instead of sending it. */
    protected static final GreenMail GREEN_MAIL;

    static {
        int smtpPort;
        try (var socket = new java.net.ServerSocket(0)) {
            smtpPort = socket.getLocalPort();
        } catch (java.io.IOException e) {
            throw new ExceptionInInitializerError(e);
        }
        GREEN_MAIL = new GreenMail(new ServerSetup(smtpPort, "127.0.0.1", "smtp"));
        GREEN_MAIL.start();
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("spring.mail.host", () -> "localhost");
        registry.add("spring.mail.port", () -> String.valueOf(GREEN_MAIL.getSmtp().getPort()));
        registry.add("spring.mail.properties.mail.smtp.auth", () -> "false");
        registry.add("app.security.hmac-pepper", () -> "test-hmac-pepper");
        registry.add("app.security.password-pepper", () -> "test-password-pepper");
        // Fixed test-only DEK (32 bytes, base64). Never a real secret.
        registry.add("app.crypto.envelope-dek-base64",
            () -> java.util.Base64.getEncoder().encodeToString(new byte[32]));
        registry.add("app.base-url", () -> "http://localhost:8080");
        registry.add("management.health.mail.enabled", () -> "false");
        registry.add("app.smtp.allow-plaintext-dev", () -> "true"); // test-only hatch (decision D14)
    }

    /** Most recent email sent to the given recipient, or null. */
    protected static jakarta.mail.Message lastEmailTo(String recipient) throws Exception {
        for (jakarta.mail.Message message : GREEN_MAIL.getReceivedMessages()) {
            for (jakarta.mail.Address to : message.getRecipients(jakarta.mail.Message.RecipientType.TO)) {
                if (to.toString().equalsIgnoreCase(recipient)) {
                    return message;
                }
            }
        }
        return null;
    }

    /** Extracts the first /verify-email?token=... or /reset-password?token=... link from an email. */
    protected static String tokenFrom(jakarta.mail.Message message) throws Exception {
        String body = message.getContent().toString();
        java.util.regex.Matcher matcher = java.util.regex.Pattern
            .compile("token=([0-9a-f]{64})").matcher(body);
        if (!matcher.find()) {
            throw new AssertionError("no token link found in email body: " + body);
        }
        return matcher.group(1);
    }
}
