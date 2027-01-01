package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import nl.pqsign.cryptomail.security.PasswordService;
import nl.pqsign.cryptomail.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class PasswordResetTest extends PostgresTestBase {

    @Autowired
    MockMvc mvc;

    @Autowired
    UserRepository users;

    @Test
    void passwordResetFlow() throws Exception {
        String email = "erin@example.com";
        var user = users.create(email, "Erin", new PasswordService("test-password-pepper").hash("old-password-123"));
        users.markEmailVerified(user.id());

        // Generic response whether or not the account exists.
        mvc.perform(post("/reset-password").with(csrf()).param("email", email))
            .andExpect(redirectedUrl("/reset-password?sent"));
        mvc.perform(post("/reset-password").with(csrf()).param("email", "nobody@example.com"))
            .andExpect(redirectedUrl("/reset-password?sent"));

        var mail = lastEmailTo(email);
        assertThat(mail).isNotNull();
        String token = tokenFrom(mail);

        mvc.perform(post("/reset-password/confirm").with(csrf())
                .param("token", token).param("password", "new-password-456"))
            .andExpect(redirectedUrl("/login?reset"));

        mvc.perform(formLogin().user(email).password("old-password-123"))
            .andExpect(redirectedUrl("/login?error"));
        mvc.perform(formLogin().user(email).password("new-password-456"))
            .andExpect(redirectedUrl("/dashboard"));

        // Reset token is single-use: reusing it re-renders the form with an error.
        mvc.perform(post("/reset-password/confirm").with(csrf())
                .param("token", token).param("password", "another-password-789"))
            .andExpect(status().isOk());
    }
}
