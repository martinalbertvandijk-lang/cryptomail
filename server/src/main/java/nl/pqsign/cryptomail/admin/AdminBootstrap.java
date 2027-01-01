package nl.pqsign.cryptomail.admin;

import nl.pqsign.cryptomail.user.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

/** Single-admin bootstrap (placeholder): promotes an existing verified user whose account email
 *  matches ADMIN_EMAIL. The admin must still enable TOTP; /admin/** requires TOTP passed. */
@Component
public class AdminBootstrap implements ApplicationRunner {

    private final UserRepository users;
    private final String adminEmail;

    public AdminBootstrap(UserRepository users, @Value("${app.admin.email:}") String adminEmail) {
        this.users = users;
        this.adminEmail = adminEmail;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (adminEmail == null || adminEmail.isBlank()) {
            return; // no admin configured — placeholder until an admin account is supplied
        }
        users.findByEmail(adminEmail).ifPresent(user -> {
            if (!user.isAdmin()) {
                users.setAdmin(user.id(), true);
            }
        });
    }
}
