package nl.pqsign.cryptomail.auth;

import jakarta.servlet.http.HttpSession;
import java.time.Instant;
import java.util.UUID;
import nl.pqsign.cryptomail.user.UserRepository;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class TotpController {

    private final TotpService totp;
    private final UserRepository users;

    public TotpController(TotpService totp, UserRepository users) {
        this.totp = totp;
        this.users = users;
    }

    @GetMapping("/totp")
    String totpPage(HttpSession session) {
        if (!challengeValid(session)) {
            return "redirect:/login?error=totp";
        }
        return "totp";
    }

    @PostMapping("/totp/verify")
    String verify(@RequestParam String code, HttpSession session) {
        if (!challengeValid(session)) {
            return "redirect:/login?error=totp";
        }
        UUID userId = UUID.fromString((String) session.getAttribute(TotpAwareAuthenticationSuccessHandler.CHALLENGE_USER));
        if (totp.verifyCode(userId, code)) {
            session.setAttribute(TotpAwareAuthenticationSuccessHandler.TOTP_PASSED, true);
            session.removeAttribute(TotpAwareAuthenticationSuccessHandler.CHALLENGE_USER);
            session.removeAttribute(TotpAwareAuthenticationSuccessHandler.CHALLENGE_EXPIRY);
            return "redirect:/dashboard";
        }
        return "redirect:/totp?error";
    }

    @PostMapping("/totp/enable")
    String enable(Authentication authentication, Model model) {
        var user = users.findByEmail(authentication.getName()).orElseThrow();
        model.addAttribute("setup", totp.startSetup(user));
        return "totp-setup";
    }

    @PostMapping("/totp/enable/confirm")
    String confirmEnable(@RequestParam String code, Authentication authentication) {
        var user = users.findByEmail(authentication.getName()).orElseThrow();
        return totp.confirmEnable(user.id(), code)
            ? "redirect:/dashboard?totp=enabled"
            : "redirect:/dashboard?totp=error";
    }

    @PostMapping("/totp/disable")
    String disable(@RequestParam String code, Authentication authentication) {
        var user = users.findByEmail(authentication.getName()).orElseThrow();
        if (totp.verifyCode(user.id(), code)) {
            totp.disable(user.id());
            return "redirect:/dashboard?totp=disabled";
        }
        return "redirect:/dashboard?totp=error";
    }

    private boolean challengeValid(HttpSession session) {
        Object user = session.getAttribute(TotpAwareAuthenticationSuccessHandler.CHALLENGE_USER);
        Object expiry = session.getAttribute(TotpAwareAuthenticationSuccessHandler.CHALLENGE_EXPIRY);
        return user != null && expiry instanceof Long exp && exp > Instant.now().toEpochMilli();
    }
}
