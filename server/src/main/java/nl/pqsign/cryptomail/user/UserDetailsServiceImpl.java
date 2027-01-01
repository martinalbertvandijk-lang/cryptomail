package nl.pqsign.cryptomail.user;

import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
public class UserDetailsServiceImpl implements UserDetailsService {

    private final UserRepository users;

    public UserDetailsServiceImpl(UserRepository users) {
        this.users = users;
    }

    @Override
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        UserRecord user = users.findByEmail(email)
            .orElseThrow(() -> new UsernameNotFoundException("unknown account"));
        return User.withUsername(user.email())
            .password(user.passwordHash() != null ? user.passwordHash() : "!social-only-no-password!")
            .roles(user.isAdmin() ? new String[]{"USER", "ADMIN"} : new String[]{"USER"})
            .disabled(!user.emailVerified())   // email verification required (brief section 7)
            .accountLocked(!user.active())     // admin suspend
            .build();
    }
}
