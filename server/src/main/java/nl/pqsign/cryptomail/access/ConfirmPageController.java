package nl.pqsign.cryptomail.access;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/** Email-link confirmation page. GET shows sender identity + match-code form without consuming
 *  the token; only POST with the correct match code consumes it (brief section 5 step 4). */
@Controller
public class ConfirmPageController {

    private final AccessRequestService service;

    public ConfirmPageController(AccessRequestService service) {
        this.service = service;
    }

    @GetMapping("/access/confirm")
    String confirmPage(@RequestParam String token, Model model) {
        var page = service.confirmPage(token);
        if (page.isEmpty()) {
            return "access-invalid";
        }
        model.addAttribute("senderName", page.get().senderName());
        model.addAttribute("sentAt", page.get().sentAt());
        model.addAttribute("token", token);
        return "access-confirm";
    }

    @PostMapping("/access/confirm")
    String confirm(@RequestParam String token, @RequestParam String matchCode, Model model) {
        try {
            service.confirm(token, matchCode);
            return "redirect:/access/done";
        } catch (AccessException e) {
            model.addAttribute("error", e.getMessage());
            model.addAttribute("token", token);
            return "access-confirm";
        }
    }

    @GetMapping("/access/done")
    String done() {
        return "access-done";
    }
}
