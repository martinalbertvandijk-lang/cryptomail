package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.warrenstrange.googleauth.GoogleAuthenticator;
import nl.pqsign.cryptomail.auth.TotpService;
import nl.pqsign.cryptomail.security.PasswordService;
import nl.pqsign.cryptomail.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
class TotpTest extends PostgresTestBase {

    @Autowired
    MockMvc mvc;

    @Autowired
    UserRepository users;

    @Autowired
    TotpService totp;

    private String currentCode(String secret) {
        return String.format("%06d", new GoogleAuthenticator().getTotpPassword(secret));
    }

    private String createVerifiedUser(String email) {
        var user = users.create(email, "Totp User", new PasswordService("test-password-pepper").hash("correct-horse-123"));
        users.markEmailVerified(user.id());
        return email;
    }

    @Test
    void totpLoginFlow() throws Exception {
        String email = createVerifiedUser("totp@example.com");

        MvcResult setupResult = mvc.perform(post("/totp/enable").with(csrf()).with(user(email)))
            .andExpect(status().isOk()).andReturn();
        TotpService.TotpSetup setup = (TotpService.TotpSetup) setupResult.getModelAndView().getModel().get("setup");
        assertThat(setup.recoveryCodes()).hasSize(10);

        mvc.perform(post("/totp/enable/confirm").with(csrf()).with(user(email)).param("code", currentCode(setup.secret())))
            .andExpect(redirectedUrl("/dashboard?totp=enabled"));
        assertThat(users.findByEmail(email).orElseThrow().totpEnabled()).isTrue();

        // Password login now requires the second factor.
        MvcResult loginResult = mvc.perform(formLogin().user(email).password("correct-horse-123"))
            .andExpect(redirectedUrl("/totp")).andReturn();
        MockHttpSession session = (MockHttpSession) loginResult.getRequest().getSession(false);

        mvc.perform(post("/totp/verify").with(csrf()).session(session).param("code", "not-a-code"))
            .andExpect(redirectedUrl("/totp?error"));

        mvc.perform(post("/totp/verify").with(csrf()).session(session).param("code", currentCode(setup.secret())))
            .andExpect(redirectedUrl("/dashboard"));
    }

    @Test
    void recoveryCodeWorksOnce() throws Exception {
        String email = createVerifiedUser("recovery@example.com");
        var user = users.findByEmail(email).orElseThrow();
        TotpService.TotpSetup setup = totp.startSetup(user);
        assertThat(totp.confirmEnable(user.id(), currentCode(setup.secret()))).isTrue();
        String recoveryCode = setup.recoveryCodes().get(0);

        MvcResult loginResult = mvc.perform(formLogin().user(email).password("correct-horse-123"))
            .andExpect(redirectedUrl("/totp")).andReturn();
        MockHttpSession session = (MockHttpSession) loginResult.getRequest().getSession(false);
        mvc.perform(post("/totp/verify").with(csrf()).session(session).param("code", recoveryCode))
            .andExpect(redirectedUrl("/dashboard"));

        // The same recovery code cannot be used again.
        MvcResult secondLogin = mvc.perform(formLogin().user(email).password("correct-horse-123"))
            .andExpect(redirectedUrl("/totp")).andReturn();
        MockHttpSession secondSession = (MockHttpSession) secondLogin.getRequest().getSession(false);
        mvc.perform(post("/totp/verify").with(csrf()).session(secondSession).param("code", recoveryCode))
            .andExpect(redirectedUrl("/totp?error"));
    }
}
