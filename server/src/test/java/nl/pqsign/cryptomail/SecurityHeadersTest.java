package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
    "management.endpoint.health.show-details=always",
    "management.health.mail.enabled=false" // no SMTP server in this test; GreenMail covers SMTP later
})
@AutoConfigureMockMvc
class SecurityHeadersTest extends PostgresTestBase {

    @Autowired
    MockMvc mvc;

    @Test
    void securityHeadersArePresent() throws Exception {
        MockHttpServletResponse response = mvc.perform(get("/actuator/health").secure(true))
            .andReturn().getResponse(); // HSTS is only emitted on secure requests
        assertThat(response.getStatus())
            .as("health response body: %s", response.getContentAsString())
            .isEqualTo(200);
        assertThat(response.getHeader("Content-Security-Policy"))
            .contains("default-src 'self'")
            .contains("frame-ancestors 'none'");
        assertThat(response.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(response.getHeader("Strict-Transport-Security")).isNotBlank();
        assertThat(response.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(response.getHeader("X-Frame-Options")).isEqualTo("DENY");
    }
}
