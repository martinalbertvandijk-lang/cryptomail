package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.LocalDate;
import java.util.UUID;
import nl.pqsign.cryptomail.auth.TotpAwareAuthenticationSuccessHandler;
import nl.pqsign.cryptomail.plan.PlanService;
import nl.pqsign.cryptomail.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class StatsAdminTest extends PostgresTestBase {

    @Autowired MockMvc mvc;
    @Autowired UserRepository users;
    @Autowired JdbcTemplate jdbc;
    @Autowired PlanService plans;

    private nl.pqsign.cryptomail.user.UserRecord createUser(String email) {
        var user = users.create(email, "User", "hash-unused");
        users.markEmailVerified(user.id());
        return user;
    }

    private MockHttpSession adminSession(String email) {
        var admin = users.findByEmail(email).orElseThrow();
        users.setAdmin(admin.id(), true);
        users.setTotpEnabled(admin.id(), true); // TOTP mandatory for the admin area
        MockHttpSession session = new MockHttpSession();
        session.setAttribute(TotpAwareAuthenticationSuccessHandler.TOTP_PASSED, true);
        return session;
    }

    @Test
    void usagePageShowsCountersAgainstPlanLimits() throws Exception {
        var user = createUser("stats@example.com");
        jdbc.update("INSERT INTO usage_counters (user_id, period, messages, attachment_bytes, releases, smtp_failures) "
                + "VALUES (?,?,?,?,?,?)", user.id(), java.time.YearMonth.now().toString(), 3, 2048, 2, 1);
        jdbc.update("INSERT INTO daily_stats (user_id, day, messages, releases) VALUES (?,?,?,?)",
            user.id(), LocalDate.now(), 3, 2);

        mvc.perform(get("/usage").with(user("stats@example.com")))
            .andExpect(status().isOk())
            .andExpect(result -> assertThat(result.getResponse().getContentAsString())
                .contains("FREE").contains("<progress").contains("polyline"));
    }

    @Test
    void adminAreaRequiresAdminRoleAndTotp() throws Exception {
        createUser("normal@example.com");
        mvc.perform(get("/admin").with(user("normal@example.com")))
            .andExpect(status().isForbidden());

        createUser("admin@example.com");
        // Admin role but no TOTP passed -> the TOTP enforcement filter redirects to /totp.
        users.setAdmin(users.findByEmail("admin@example.com").orElseThrow().id(), true);
        users.setTotpEnabled(users.findByEmail("admin@example.com").orElseThrow().id(), true);
        mvc.perform(get("/admin").with(user("admin@example.com").roles("ADMIN")))
            .andExpect(redirectedUrl("/totp"));

        // Admin role + TOTP passed -> allowed.
        mvc.perform(get("/admin").with(user("admin@example.com").roles("ADMIN")).session(adminSession("admin@example.com")))
            .andExpect(status().isOk());
    }

    @Test
    void adminCanSuspendAndAssignPlans() throws Exception {
        var target = createUser("target@example.com");
        createUser("admin2@example.com");
        MockHttpSession session = adminSession("admin2@example.com");

        mvc.perform(post("/admin/users/" + target.id() + "/suspend").with(user("admin2@example.com").roles("ADMIN"))
                .session(session).with(csrf()))
            .andExpect(redirectedUrl("/admin/users"));
        assertThat(users.findById(target.id()).orElseThrow().status()).isEqualTo("SUSPENDED");

        mvc.perform(post("/admin/plans/assign").with(user("admin2@example.com").roles("ADMIN"))
                .session(session).with(csrf())
                .param("userId", target.id().toString()).param("planCode", "PRO"))
            .andExpect(redirectedUrl("/admin/plans"));
        assertThat(plans.entitlementsFor(target.id()).messagesPerMonth()).isEqualTo(500);
    }

    @Test
    void abuseReportsAreStoredAndListedForAdmin() throws Exception {
        var user = createUser("reporter@example.com");
        mvc.perform(post("/api/abuse-reports").with(user("reporter@example.com"))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"reason\":\"spam content\"}"))
            .andExpect(status().isOk());
        Integer reports = jdbc.queryForObject("SELECT count(*) FROM abuse_reports WHERE reason = 'spam content'",
            Integer.class);
        assertThat(reports).isEqualTo(1);

        createUser("admin3@example.com");
        mvc.perform(get("/admin/reports").with(user("admin3@example.com").roles("ADMIN"))
                .session(adminSession("admin3@example.com")))
            .andExpect(status().isOk())
            .andExpect(result -> assertThat(result.getResponse().getContentAsString())
                .contains("spam content"));
    }
}
