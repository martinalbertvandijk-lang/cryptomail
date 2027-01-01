package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import nl.pqsign.cryptomail.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class RegistrationLoginTest extends PostgresTestBase {

    @Autowired
    MockMvc mvc;

    @Autowired
    UserRepository users;

    @Test
    void registerSendsVerificationMailAndLoginRequiresVerification() throws Exception {
        String email = "alice@example.com";
        mvc.perform(post("/register").with(csrf())
                .param("email", email).param("password", "correct-horse-123").param("displayName", "Alice"))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/register?sent"));

        var user = users.findByEmail(email).orElseThrow();
        assertThat(user.emailVerified()).isFalse();
        assertThat(user.passwordHash()).startsWith("$argon2id$"); // Argon2id, never plaintext

        var mail = lastEmailTo(email);
        assertThat(mail).isNotNull();
        String token = tokenFrom(mail);

        // GET on the email link must NOT consume the token (mail scanners).
        mvc.perform(get("/verify-email").param("token", token)).andExpect(status().isOk());
        assertThat(users.findByEmail(email).orElseThrow().emailVerified()).isFalse();

        // Password login before verification is rejected.
        mvc.perform(formLogin().user(email).password("correct-horse-123"))
            .andExpect(redirectedUrl("/login?error"));

        // POST consumes the token and verifies the account.
        mvc.perform(post("/verify-email").with(csrf()).param("token", token))
            .andExpect(redirectedUrl("/login?verified"));
        assertThat(users.findByEmail(email).orElseThrow().emailVerified()).isTrue();

        // Token is single-use.
        mvc.perform(post("/verify-email").with(csrf()).param("token", token))
            .andExpect(redirectedUrl("/login?error=verify"));

        // Login now succeeds -> dashboard (no TOTP enabled yet).
        mvc.perform(formLogin().user(email).password("correct-horse-123"))
            .andExpect(redirectedUrl("/dashboard"));
    }

    @Test
    void wrongPasswordIsRejected() throws Exception {
        String email = "bob@example.com";
        users.create(email, "Bob", new nl.pqsign.cryptomail.security.PasswordService("test-password-pepper")
            .hash("correct-horse-123"));
        users.markEmailVerified(users.findByEmail(email).orElseThrow().id());

        mvc.perform(formLogin().user(email).password("wrong-password-123"))
            .andExpect(redirectedUrl("/login?error"));
        mvc.perform(formLogin().user(email).password("correct-horse-123"))
            .andExpect(redirectedUrl("/dashboard"));
    }

    @Test
    void registrationIsEnumerationSafe() throws Exception {
        // Registering the same email twice yields the identical generic outcome.
        mvc.perform(post("/register").with(csrf())
                .param("email", "carol@example.com").param("password", "correct-horse-123"))
            .andExpect(redirectedUrl("/register?sent"));
        mvc.perform(post("/register").with(csrf())
                .param("email", "carol@example.com").param("password", "correct-horse-123"))
            .andExpect(redirectedUrl("/register?sent"));
    }

    @Test
    void weakPasswordIsRefused() throws Exception {
        mvc.perform(post("/register").with(csrf())
                .param("email", "dave@example.com").param("password", "short"))
            .andExpect(status().isOk()); // re-renders register with error
        assertThat(users.findByEmail("dave@example.com")).isEmpty();
    }
}
