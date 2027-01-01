package nl.pqsign.cryptomail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.UUID;
import nl.pqsign.cryptomail.plan.PlanService;
import nl.pqsign.cryptomail.security.PasswordService;
import nl.pqsign.cryptomail.usage.LimitExceededException;
import nl.pqsign.cryptomail.usage.UsageService;
import nl.pqsign.cryptomail.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest
class PlanLimitsTest extends PostgresTestBase {

    @Autowired
    UsageService usage;

    @Autowired
    PlanService plans;

    @Autowired
    UserRepository users;

    private UUID freeUser(String email) {
        var user = users.create(email, null, new PasswordService("test-password-pepper").hash("correct-horse-123"));
        users.markEmailVerified(user.id());
        return user.id();
    }

    @Test
    void freePlanMonthlyMessageLimitIsEnforced() {
        UUID user = freeUser("free@example.com");
        for (int i = 0; i < 5; i++) {
            usage.reserveMessage(user, 1_000, 3);
        }
        assertThatThrownBy(() -> usage.reserveMessage(user, 1_000, 3))
            .isInstanceOf(LimitExceededException.class)
            .hasFieldOrPropertyWithValue("reason", LimitExceededException.Reason.MESSAGES_PER_MONTH);
        assertThat(usage.usage(user).messages()).isEqualTo(5);
    }

    @Test
    void attachmentSizeAndValidityLimitsAreEnforced() {
        UUID user = freeUser("free2@example.com");
        assertThatThrownBy(() -> usage.reserveMessage(user, 2L * 1024 * 1024, 3))
            .isInstanceOf(LimitExceededException.class)
            .hasFieldOrPropertyWithValue("reason", LimitExceededException.Reason.ATTACHMENT_SIZE);
        assertThatThrownBy(() -> usage.reserveMessage(user, 1_000, 4))
            .isInstanceOf(LimitExceededException.class)
            .hasFieldOrPropertyWithValue("reason", LimitExceededException.Reason.VALIDITY);
        usage.reserveMessage(user, 1_000, 3); // within limits
        assertThat(usage.usage(user).messages()).isEqualTo(1);
    }

    @Test
    void manualPlanOverrideRaisesLimits() {
        UUID user = freeUser("pro@example.com");
        plans.assignPlan(user, "PRO", true);
        var entitlements = plans.entitlementsFor(user);
        assertThat(entitlements.messagesPerMonth()).isEqualTo(500);
        assertThat(entitlements.maxValidityDays()).isEqualTo(365);
        for (int i = 0; i < 6; i++) { // more than Free allows, within Pro
            usage.reserveMessage(user, 1_000, 30);
        }
        assertThat(usage.usage(user).messages()).isEqualTo(6);
    }

    @Test
    void releaseAndSmtpFailureCountersAreTracked() {
        UUID user = freeUser("counters@example.com");
        usage.reserveMessage(user, 1_000, 3);
        usage.recordRelease(user);
        usage.recordRelease(user);
        usage.recordSmtpFailure(user);
        var current = usage.usage(user);
        assertThat(current.messages()).isEqualTo(1);
        assertThat(current.releases()).isEqualTo(2);
        assertThat(current.smtpFailures()).isEqualTo(1);
        assertThat(current.attachmentBytes()).isEqualTo(1_000);
    }
}
