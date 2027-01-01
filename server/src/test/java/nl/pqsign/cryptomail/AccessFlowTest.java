package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;
import nl.pqsign.cryptomail.messaging.MessageService;
import nl.pqsign.cryptomail.pq.PqKeyService;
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
class AccessFlowTest extends PostgresTestBase {

    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired MessageService messages;
    @Autowired JdbcTemplate jdbc;
    @Autowired nl.pqsign.cryptomail.access.AccessRequestService accessService;

    private record Setup(UUID senderId, UUID messageId, byte[] b, HybridTestClient client) {}

    private Setup setup(String suffix) throws Exception {
        var sender = users.create("sender-" + suffix + "@example.com", "Sender Alice", "hash-unused");
        users.markEmailVerified(sender.id());
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        UUID messageId = UUID.randomUUID();
        messages.create(sender.id(), messageId.toString(), "recipient-" + suffix + "@example.com",
            Base64.getEncoder().encodeToString(b), 3, false, "recipient", 100, "00".repeat(32));
        return new Setup(sender.id(), messageId, b, HybridTestClient.create());
    }

    private static String field(String json, String name) {
        var matcher = java.util.regex.Pattern.compile("\"" + name + "\":\"([^\"]*)\"").matcher(json);
        assertThat(matcher.find()).as("field %s in %s", name, json).isTrue();
        return matcher.group(1);
    }

    private static String normalizeIds(String json) {
        return json.replaceAll("[0-9a-f]{8}-[0-9a-f-]{27,}", "UUID")
            .replaceAll("[0-9a-f]{64}", "TOKEN");
    }

    @Test
    void fullAccessFlowReleasesWrappedBToPollingTab() throws Exception {
        Setup s = setup("flow");
        String recipient = "recipient-flow@example.com";

        MvcResult requestResult = mvc.perform(post("/api/access-requests")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"messageId\":\"" + s.messageId() + "\",\"email\":\"" + recipient + "\","
                    + "\"clientPublicKey\":\"" + s.client().publicKey() + "\",\"matchCode\":\"123456\"}"))
            .andExpect(status().isOk()).andReturn();
        String response = requestResult.getResponse().getContentAsString();
        assertThat(response).contains("requestId").contains("pollToken").contains("PENDING");
        String requestId = field(response, "requestId");
        String pollToken = field(response, "pollToken");

        var mail = lastEmailTo(recipient);
        assertThat(mail).isNotNull();
        String loginToken = tokenFrom(mail);

        // Anti-enumeration: wrong address yields the identical response shape and no email.
        MvcResult wrongResult = mvc.perform(post("/api/access-requests")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"messageId\":\"" + s.messageId() + "\",\"email\":\"wrong-flow@example.com\","
                    + "\"clientPublicKey\":\"" + s.client().publicKey() + "\",\"matchCode\":\"123456\"}"))
            .andExpect(status().isOk()).andReturn();
        assertThat(normalizeIds(wrongResult.getResponse().getContentAsString()))
            .isEqualTo(normalizeIds(response));
        assertThat(lastEmailTo("wrong-flow@example.com")).isNull();

        // GET shows sender identity and does NOT consume the token (mail-scanner safe).
        mvc.perform(get("/access/confirm").param("token", loginToken))
            .andExpect(status().isOk())
            .andExpect(content().string(org.hamcrest.Matchers.containsString("Sender Alice")));
        assertThat(accessService.confirmPage(loginToken)).isPresent();

        // Wrong match code is rejected without consuming the token.
        mvc.perform(post("/access/confirm").with(csrf()).param("token", loginToken).param("matchCode", "000000"))
            .andExpect(status().isOk())
            .andExpect(content().string(org.hamcrest.Matchers.containsString("Wrong match code")));
        assertThat(accessService.confirmPage(loginToken)).isPresent();

        // Correct match code consumes the token and releases wrapped B.
        mvc.perform(post("/access/confirm").with(csrf()).param("token", loginToken).param("matchCode", "123456"))
            .andExpect(redirectedUrl("/access/done"));
        assertThat(accessService.confirmPage(loginToken)).isEmpty();

        MvcResult pollResult = mvc.perform(get("/api/access-requests/" + requestId + "/status")
                .header("X-Poll-Token", pollToken))
            .andExpect(status().isOk()).andReturn();
        String pollBody = pollResult.getResponse().getContentAsString();
        assertThat(pollBody).contains("RELEASED").contains("wrappedB");

        var wrapped = new PqKeyService.WrappedKey(
            field(pollBody, "kemAlgorithm"), field(pollBody, "kemCiphertext"),
            field(pollBody, "ephemeralPublicKey"), field(pollBody, "nonce"), field(pollBody, "ciphertext"));
        assertThat(s.client().unwrap(wrapped)).isEqualTo(s.b()); // recipient tab recovers key part B

        assertThat(messages.findById(s.messageId()).orElseThrow().releaseCount()).isEqualTo(1);
        Integer audits = jdbc.queryForObject("SELECT count(*) FROM audit_log "
            + "WHERE event_type = 'key.released' AND message_id = ?", Integer.class, s.messageId());
        assertThat(audits).isEqualTo(1);
    }

    @Test
    void revokedMessageCannotBeReleased() throws Exception {
        Setup s = setup("revoked");
        messages.revoke(s.senderId(), s.messageId());

        mvc.perform(post("/api/access-requests")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"messageId\":\"" + s.messageId() + "\",\"email\":\"recipient-revoked@example.com\","
                    + "\"clientPublicKey\":\"" + s.client().publicKey() + "\",\"matchCode\":\"123456\"}"))
            .andExpect(status().isOk());
        assertThat(lastEmailTo("recipient-revoked@example.com")).isNull(); // no email, generic response
    }
}
