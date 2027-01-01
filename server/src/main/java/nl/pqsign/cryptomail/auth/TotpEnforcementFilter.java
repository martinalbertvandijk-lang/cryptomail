package nl.pqsign.cryptomail.auth;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import nl.pqsign.cryptomail.user.UserRepository;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Enforces the TOTP second factor: a password-authenticated session with TOTP enabled may not
 *  access protected pages until /totp/verify succeeded (redirect alone is not enough). */
@Component
public class TotpEnforcementFilter extends OncePerRequestFilter {

    private final UserRepository users;

    public TotpEnforcementFilter(UserRepository users) {
        this.users = users;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String uri = request.getRequestURI();
        boolean publicPath = uri.startsWith("/totp") || uri.startsWith("/login") || uri.startsWith("/logout")
            || uri.startsWith("/css/") || uri.startsWith("/actuator/health");
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (!publicPath && auth != null && auth.isAuthenticated() && !(auth instanceof AnonymousAuthenticationToken)) {
            var user = users.findByEmail(auth.getName()).orElse(null);
            boolean totpPassed = Boolean.TRUE.equals(request.getSession(false) != null
                ? request.getSession(false).getAttribute(TotpAwareAuthenticationSuccessHandler.TOTP_PASSED) : null);
            if (user != null && user.totpEnabled() && !totpPassed) {
                response.sendRedirect(request.getContextPath() + "/totp");
                return;
            }
        }
        chain.doFilter(request, response);
    }
}
