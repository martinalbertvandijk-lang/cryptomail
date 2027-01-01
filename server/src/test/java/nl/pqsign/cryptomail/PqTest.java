package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.security.SecureRandom;
import nl.pqsign.cryptomail.pq.HttpPqKeyService;
import nl.pqsign.cryptomail.pq.LocalPqKeyService;
import nl.pqsign.cryptomail.pq.PqKeyService;
import nl.pqsign.cryptomail.pq.PqUnavailableException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class PqTest extends PostgresTestBase {

    @Autowired
    PqKeyService pq;

    @Autowired
    MockMvc mvc;

    @Test
    void localSignVerifyAndWellKnownKeys() throws Exception {
        LocalPqKeyService local = (LocalPqKeyService) pq; // default implementation
        byte[] data = "ciphertext-bundle-hash".getBytes();
        byte[] signature = local.sign(data);
        assertThat(local.verify(data, signature, local.signingPublicKey())).isTrue();
        assertThat(local.verify("tampered".getBytes(), signature, local.signingPublicKey())).isFalse();

        mvc.perform(get("/.well-known/cryptomail-keys.json"))
            .andExpect(status().isOk())
            .andExpect(content().string(org.hamcrest.Matchers.containsString("ML-DSA-65")))
            .andExpect(content().string(org.hamcrest.Matchers.containsString("fingerprint")));
    }

    @Test
    void hybridKemWrapRoundTrip() throws Exception {
        HybridTestClient client = HybridTestClient.create();
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        PqKeyService.WrappedKey wrapped = pq.kemWrap(client.publicKey(), b);
        assertThat(client.unwrap(wrapped)).isEqualTo(b);
    }

    @Test
    void httpPqServiceFailsClosed() {
        HttpPqKeyService http = new HttpPqKeyService("", "", "X-API-Key");
        assertThatThrownBy(() -> http.sign(new byte[1])).isInstanceOf(PqUnavailableException.class);
        assertThatThrownBy(() -> http.kemWrap("x", new byte[1])).isInstanceOf(PqUnavailableException.class);
        assertThatThrownBy(http::publicKeys).isInstanceOf(PqUnavailableException.class);
    }
}
