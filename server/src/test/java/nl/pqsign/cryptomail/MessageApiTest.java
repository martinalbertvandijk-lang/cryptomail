package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.mail.BodyPart;
import jakarta.mail.Multipart;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;
import nl.pqsign.cryptomail.messaging.CleanupService;
import nl.pqsign.cryptomail.messaging.MessageService;
import nl.pqsign.cryptomail.security.EnvelopeEncryptionService;
import nl.pqsign.cryptomail.security.HmacService;
import nl.pqsign.cryptomail.smtp.SmtpProfileService;
import nl.pqsign.cryptomail.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
class MessageApiTest extends PostgresTestBase {

    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired JdbcTemplate jdbc;
    @Autowired MessageService messages;
    @Autowired CleanupService cleanup;
    @Autowired SmtpProfileService profiles;
    @Autowired HmacService hmac;
    @Autowired EnvelopeEncryptionService crypto;

    private UUID sender(String email) {
        var user = users.create(email, "Sender", "hash-unused");
        users.markEmailVerified(user.id());
        return user.id();
    }

    private static String randomB() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return Base64.getEncoder().encodeToString(b);
    }

    private static String bundleHash() throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest("bundle".getBytes()));
    }

    @Test
    void createStoresHmacAndEncryptedBAndReturnsPqSignature() throws Exception {
        String email = "sender1@example.com";
        UUID sender = sender(email);
        String messageId = UUID.randomUUID().toString();
        String b = randomB();

        MvcResult result = mvc.perform(post("/api/messages").with(user(email))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"messageId\":\"" + messageId + "\",\"email\":\"recipient@example.com\","
                    + "\"b\":\"" + b + "\",\"validityDays\":3,\"hasCode\":false,\"kind\":\"recipient\","
                    + "\"sizeBytes\":1000,\"ciphertextSha256\":\"" + bundleHash() + "\"}"))
            .andExpect(status().isOk()).andReturn();
        assertThat(result.getResponse().getContentAsString()).contains("signature").contains("keyId");

        UUID id = UUID.fromString(messageId);
        String recipientHmac = jdbc.queryForObject("SELECT recipient_hmac FROM messages WHERE id = ?",
            String.class, id);
        assertThat(recipientHmac).isEqualTo(hmac.emailHmac("recipient@example.com"));

        byte[] storedB = jdbc.queryForObject("SELECT b_encrypted FROM messages WHERE id = ?", byte[].class, id);
        assertThat(new String(storedB, StandardCharsets.UTF_8)).doesNotContain(b);
        assertThat(crypto.decrypt(storedB)).isEqualTo(Base64.getDecoder().decode(b));

        Integer emailCols = jdbc.queryForObject("SELECT count(*) FROM information_schema.columns "
            + "WHERE table_name = 'messages' AND column_name LIKE '%email%'", Integer.class);
        assertThat(emailCols).isZero(); // no plaintext recipient column exists
    }

    @Test
    void relaySendsMessageHtmlAttachmentThroughSenderSmtp() throws Exception {
        String email = "sender2@example.com";
        UUID sender = sender(email);
        var profile = profiles.save(sender, null, "127.0.0.1", GREEN_MAIL.getSmtp().getPort(), "NONE",
            null, null, "from@example.com");
        String messageId = UUID.randomUUID().toString();
        messages.create(sender, messageId, "recipient2@example.com", randomB(), 3, false,
            "recipient", 100, bundleHash());

        byte[] html = "<html>encrypted</html>".getBytes(StandardCharsets.UTF_8);
        mvc.perform(post("/api/messages/" + messageId + "/relay").with(user(email))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"recipient2@example.com\",\"fileBase64\":\""
                    + Base64.getEncoder().encodeToString(html) + "\",\"smtpProfileId\":\"" + profile.id() + "\"}"))
            .andExpect(status().isOk());

        var mail = lastEmailTo("recipient2@example.com");
        assertThat(mail).isNotNull();
        Multipart multipart = (Multipart) mail.getContent();
        boolean attachmentFound = false;
        for (int i = 0; i < multipart.getCount(); i++) {
            BodyPart part = multipart.getBodyPart(i);
            if ("message.html".equals(part.getFileName())) {
                attachmentFound = true;
                assertThat(part.getInputStream().readAllBytes()).isEqualTo(html);
            }
        }
        assertThat(attachmentFound).isTrue();
        assertThat(messages.findById(UUID.fromString(messageId)).orElseThrow().status()).isEqualTo("SENT");
    }

    @Test
    void revokeAndExpiryDeleteKeyPartB() throws Exception {
        String email = "sender3@example.com";
        UUID sender = sender(email);
        String revokedId = UUID.randomUUID().toString();
        messages.create(sender, revokedId, "r3@example.com", randomB(), 3, false, "recipient", 100, bundleHash());

        mvc.perform(post("/api/messages/" + revokedId + "/revoke").with(user(email)))
            .andExpect(status().isOk());
        var revoked = messages.findById(UUID.fromString(revokedId)).orElseThrow();
        assertThat(revoked.status()).isEqualTo("REVOKED");
        assertThat(revoked.bEncrypted()).isNull();

        String expiredId = UUID.randomUUID().toString();
        messages.create(sender, expiredId, "r4@example.com", randomB(), 3, false, "recipient", 100, bundleHash());
        jdbc.update("UPDATE messages SET expires_at = now() - interval '1 day' WHERE id = ?",
            UUID.fromString(expiredId));
        cleanup.runCleanup();
        var expired = messages.findById(UUID.fromString(expiredId)).orElseThrow();
        assertThat(expired.status()).isEqualTo("EXPIRED");
        assertThat(expired.bEncrypted()).isNull();
    }
}
