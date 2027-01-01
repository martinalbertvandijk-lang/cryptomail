package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

@SpringBootTest
class SchemaBaselineTest extends PostgresTestBase {

    @Autowired
    JdbcTemplate jdbc;

    @Test
    void flywayBaselineCreatedAllTables() {
        List<String> expected = List.of(
            "users", "auth_identities", "totp_secrets", "smtp_profiles", "plans",
            "subscriptions", "messages", "access_requests", "usage_counters",
            "daily_stats", "abuse_reports", "audit_log", "rate_limit_counters", "ip_log");
        for (String table : expected) {
            Integer count = jdbc.queryForObject(
                "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name = ?",
                Integer.class, table);
            assertThat(count).as("table %s exists", table).isEqualTo(1);
        }
    }

    @Test
    void recipientsAndTokensAreStoredHashedOnly() {
        Integer recipientHashCols = jdbc.queryForObject(
            "SELECT count(*) FROM information_schema.columns WHERE table_name = 'messages' AND column_name = 'recipient_hmac'",
            Integer.class);
        assertThat(recipientHashCols).isEqualTo(1);
        Integer plaintextRecipientCols = jdbc.queryForObject(
            "SELECT count(*) FROM information_schema.columns WHERE table_name = 'messages' AND column_name LIKE '%email%'",
            Integer.class);
        assertThat(plaintextRecipientCols).isZero();

        Integer tokenHashCols = jdbc.queryForObject(
            "SELECT count(*) FROM information_schema.columns WHERE table_name = 'access_requests' AND column_name LIKE '%token_hash%'",
            Integer.class);
        assertThat(tokenHashCols).isEqualTo(2);
    }

    @Test
    void defaultPlansAreSeeded() {
        Integer plans = jdbc.queryForObject("SELECT count(*) FROM plans", Integer.class);
        assertThat(plans).isEqualTo(3);
        Integer freeLimit = jdbc.queryForObject(
            "SELECT messages_per_month FROM plans WHERE code = 'FREE'", Integer.class);
        assertThat(freeLimit).isEqualTo(5);
    }
}
