package nl.pqsign.cryptomail.auth;

import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import nl.pqsign.cryptomail.user.UserRepository;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

/** After password (or OAuth) login: if TOTP is enabled, require the second factor before dashboard access. */
@Component
public class TotpAwareAuthenticationSuccessHandler implements AuthenticationSuccessHandler {

    public static final String CHALLENGE_USER = "totpChallengeUser";
    public static final String CHALLENGE_EXPIRY = "totpChallengeExpiry";
    public static final String TOTP_PASSED = "totpPassed";

    private final UserRepository users;

    public TotpAwareAuthenticationSuccessHandler(UserRepository users) {
        this.users = users;
    }

    @Override
    public void onAuthenticationSuccess(jakarta.servlet.http.HttpServletRequest request,
            jakarta.servlet.http.HttpServletResponse response, Authentication authentication) throws IOException {
        HttpSession session = request.getSession();
        users.findByEmail(authentication.getName()).ifPresent(user -> {
            try {
                if (user.totpEnabled() && !Boolean.TRUE.equals(session.getAttribute(TOTP_PASSED))) {
                    session.setAttribute(CHALLENGE_USER, user.id().toString());
                    session.setAttribute(CHALLENGE_EXPIRY,
                        Instant.now().plus(5, ChronoUnit.MINUTES).toEpochMilli());
                    response.sendRedirect(request.getContextPath() + "/totp");
                } else {
                    session.removeAttribute(TOTP_PASSED);
                    response.sendRedirect(request.getContextPath() + "/dashboard");
                }
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        });
    }
}
