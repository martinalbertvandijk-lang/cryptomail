package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;
import nl.pqsign.cryptomail.messaging.MessageService;
import nl.pqsign.cryptomail.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

@SpringBootTest(properties = "app.rate-limit.access-requests-per-minute=2")
@AutoConfigureMockMvc
class HardeningTest extends PostgresTestBase {

    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired UserRepository users;
    @Autowired MessageService messages;

    private static RequestPostProcessor ip(String ip) {
        return request -> {
            request.setRemoteAddr(ip);
            return request;
        };
    }

    private static String accessBody(UUID messageId, String email) {
        return "{\"messageId\":\"" + messageId + "\",\"email\":\"" + email + "\","
            + "\"clientPublicKey\":\"eA==.eQ==\",\"matchCode\":\"123456\"}";
    }

    @Test
    void rateLimitsAreEnforcedAndCountersLiveInPostgres() throws Exception {
        String body = accessBody(UUID.randomUUID(), "rl@example.com");
        for (int i = 0; i < 2; i++) {
            mvc.perform(post("/api/access-requests").with(ip("10.1.1.1"))
                    .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isOk());
        }
        mvc.perform(post("/api/access-requests").with(ip("10.1.1.1"))
                .contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isTooManyRequests());

        Integer counters = jdbc.queryForObject(
            "SELECT count(*) FROM rate_limit_counters WHERE bucket LIKE 'ip:10.1.1.1:%'", Integer.class);
        assertThat(counters).isGreaterThan(0);
    }

    @Test
    void enumerationResponsesAreIdenticalForUnknownMessages() throws Exception {
        var sender = users.create("enum-sender@example.com", "Enum", "hash-unused");
        users.markEmailVerified(sender.id());
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        UUID messageId = UUID.randomUUID();
        messages.create(sender.id(), messageId.toString(), "enum-recipient@example.com",
            Base64.getEncoder().encodeToString(b), 3, false, "recipient", 100, "00".repeat(32));

        String existingButWrongAddress = mvc.perform(post("/api/access-requests").with(ip("10.2.2.2"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(accessBody(messageId, "nobody@example.com")))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String unknownMessage = mvc.perform(post("/api/access-requests").with(ip("10.2.2.2"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(accessBody(UUID.randomUUID(), "nobody@example.com")))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();

        java.util.function.Function<String, String> normalize = json -> json
            .replaceAll("[0-9a-f]{8}-[0-9a-f-]{27,}", "UUID").replaceAll("[0-9a-f]{64}", "TOKEN");
        assertThat(normalize.apply(unknownMessage)).isEqualTo(normalize.apply(existingButWrongAddress));
        assertThat(lastEmailTo("nobody@example.com")).isNull();
    }

    @Test
    void logsNeverContainPasswordsOrPlaintextEmails() throws Exception {
        ch.qos.logback.classic.Logger root = (ch.qos.logback.classic.Logger) LoggerFactory
            .getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        root.addAppender(appender);
        try {
            mvc.perform(post("/register").with(csrf())
                    .param("email", "scrub@example.com").param("password", "supersecret-123"));
            mvc.perform(formLogin().user("scrub@example.com").password("wrong-password-xyz"));
        } finally {
            root.detachAppender(appender);
        }
        for (ILoggingEvent event : appender.list) {
            // Assert on application/framework logs only; GreenMail (the fake SMTP sink in tests)
            // logs its own dummy account creation and is not part of the application's log surface.
            if (!event.getLoggerName().startsWith("nl.pqsign")
                && !event.getLoggerName().startsWith("org.springframework")) {
                continue;
            }
            String message = event.getFormattedMessage();
            assertThat(message)
                .doesNotContain("supersecret-123")
                .doesNotContain("wrong-password-xyz")
                .doesNotContain("scrub@example.com");
        }
    }

    @Test
    void templatesReferenceNoThirdPartyResources() throws Exception {
        Path templates = Path.of("src/main/resources/templates");
        try (var stream = Files.list(templates)) {
            for (Path template : stream.filter(p -> p.toString().endsWith(".html")).toList()) {
                String html = Files.readString(template);
                assertThat(html).as("no external resources in %s", template.getFileName())
                    .doesNotContain("src=\"http").doesNotContain("href=\"http");
            }
        }
    }
}
