package nl.pqsign.cryptomail.auth;

import nl.pqsign.cryptomail.mail.SystemMailService;
import nl.pqsign.cryptomail.security.HmacService;
import nl.pqsign.cryptomail.security.PasswordService;
import nl.pqsign.cryptomail.user.UserRepository;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/** Browser flows: registration, email verification, password reset, dashboard.
 *  GET on email links never consumes a token (mail-scanner safe); only POST does. */
@Controller
public class AuthPageController {

    private final UserRepository users;
    private final PasswordService passwords;
    private final EmailTokenService emailTokens;
    private final SystemMailService mail;
    private final HmacService hmac;
    private final nl.pqsign.cryptomail.ratelimit.RateLimitService rateLimits;
    private final jakarta.servlet.http.HttpServletRequest httpRequest;

    @org.springframework.beans.factory.annotation.Value("${app.rate-limit.register-per-hour:20}")
    int registerLimit;

    public AuthPageController(UserRepository users, PasswordService passwords,
            EmailTokenService emailTokens, SystemMailService mail, HmacService hmac,
            nl.pqsign.cryptomail.ratelimit.RateLimitService rateLimits,
            jakarta.servlet.http.HttpServletRequest httpRequest) {
        this.users = users;
        this.passwords = passwords;
        this.emailTokens = emailTokens;
        this.mail = mail;
        this.hmac = hmac;
        this.rateLimits = rateLimits;
        this.httpRequest = httpRequest;
    }

    @GetMapping("/login")
    String login(Model model, org.springframework.beans.factory.ObjectProvider<org.springframework.security.oauth2.client.registration.ClientRegistrationRepository> registrations) {
        model.addAttribute("oauthEnabled", registrations.getIfAvailable() != null);
        return "login";
    }

    @GetMapping("/register")
    String registerForm() {
        return "register";
    }

    @PostMapping("/register")
    String register(@RequestParam String email, @RequestParam String password,
            @RequestParam(required = false, defaultValue = "") String displayName,
            Model model) {
        String normalized = HmacService.normalizeEmail(email);
        if (!isPlausibleEmail(normalized)) {
            model.addAttribute("error", "error.invalidEmail");
            return "register";
        }
        // Abuse protection for open registration (brief section 7): per-IP and per-email limits.
        String ip = httpRequest.getRemoteAddr();
        boolean allowed = rateLimits.tryAcquire("ip:" + ip + ":register", registerLimit,
                java.time.temporal.ChronoUnit.HOURS).allowed()
            & rateLimits.tryAcquire("email:" + hmac.emailHmac(normalized) + ":register", registerLimit,
                java.time.temporal.ChronoUnit.HOURS).allowed();
        if (!allowed) {
            throw new nl.pqsign.cryptomail.ratelimit.RateLimitExceededException();
        }
        // Identical outcome whether or not the account exists (no enumeration).
        if (!users.existsByEmail(normalized)) {
            try {
                var user = users.create(normalized, displayName.isBlank() ? null : displayName, passwords.hash(password));
                String token = emailTokens.create(user.id(), "VERIFY_EMAIL", 24 * 60L);
                mail.sendVerificationEmail(user.email(), token, LocaleContextHolder.getLocale());
            } catch (IllegalArgumentException e) {
                model.addAttribute("error", "error.weakPassword");
                return "register";
            }
        }
        return "redirect:/register?sent";
    }

    @GetMapping("/verify-email")
    String verifyEmailPage(@RequestParam String token, Model model) {
        model.addAttribute("token", token);
        return "verify-email";
    }

    @PostMapping("/verify-email")
    String verifyEmail(@RequestParam String token) {
        var found = emailTokens.findValid(token, "VERIFY_EMAIL");
        if (found.isEmpty()) {
            return "redirect:/login?error=verify";
        }
        users.markEmailVerified(found.get().userId());
        emailTokens.consume(found.get().id());
        return "redirect:/login?verified";
    }

    @GetMapping("/reset-password")
    String resetPasswordPage(@RequestParam(required = false) String token, Model model) {
        model.addAttribute("token", token);
        return "reset-password";
    }

    @PostMapping("/reset-password")
    String requestPasswordReset(@RequestParam String email) {
        String normalized = HmacService.normalizeEmail(email);
        // Identical outcome whether or not the account exists (no enumeration).
        users.findByEmail(normalized).ifPresent(user -> {
            String token = emailTokens.create(user.id(), "RESET_PASSWORD", 60);
            mail.sendPasswordResetEmail(user.email(), token, LocaleContextHolder.getLocale());
        });
        return "redirect:/reset-password?sent";
    }

    @PostMapping("/reset-password/confirm")
    String confirmPasswordReset(@RequestParam String token, @RequestParam String password, Model model) {
        var found = emailTokens.findValid(token, "RESET_PASSWORD");
        if (found.isEmpty()) {
            model.addAttribute("error", "error.invalidToken");
            model.addAttribute("token", token);
            return "reset-password";
        }
        try {
            users.updatePassword(found.get().userId(), passwords.hash(password));
        } catch (IllegalArgumentException e) {
            model.addAttribute("error", "error.weakPassword");
            model.addAttribute("token", token);
            return "reset-password";
        }
        emailTokens.consume(found.get().id());
        return "redirect:/login?reset";
    }

    @GetMapping("/dashboard")
    String dashboard(Authentication authentication, Model model) {
        users.findByEmail(authentication.getName()).ifPresent(user -> {
            model.addAttribute("displayName", user.displayName() != null ? user.displayName() : user.email());
            model.addAttribute("totpEnabled", user.totpEnabled());
        });
        return "dashboard";
    }

    private static boolean isPlausibleEmail(String email) {
        return email.length() <= 320 && email.contains("@") && !email.startsWith("@") && !email.endsWith("@");
    }
}
