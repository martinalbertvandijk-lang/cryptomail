package nl.pqsign.cryptomail.config;

import nl.pqsign.cryptomail.auth.TotpAwareAuthenticationSuccessHandler;
import nl.pqsign.cryptomail.security.PasswordService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;

@Configuration
public class SecurityConfig {

    @Bean
    PasswordEncoder passwordEncoder(PasswordService passwordService) {
        return passwordService;
    }

    @Bean
    org.springframework.security.authentication.dao.DaoAuthenticationProvider daoAuthenticationProvider(
            nl.pqsign.cryptomail.user.UserDetailsServiceImpl userDetailsService, PasswordEncoder passwordEncoder) {
        var provider = new org.springframework.security.authentication.dao.DaoAuthenticationProvider(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder);
        return provider;
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http,
            TotpAwareAuthenticationSuccessHandler totpSuccessHandler,
            nl.pqsign.cryptomail.auth.TotpEnforcementFilter totpEnforcementFilter,
            org.springframework.security.authentication.dao.DaoAuthenticationProvider daoAuthenticationProvider,
            ObjectProvider<ClientRegistrationRepository> registrations,
            ObjectProvider<org.springframework.security.oauth2.client.userinfo.OAuth2UserService<org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest, OAuth2User>> oauth2UserService)
            throws Exception {
        http
            .authenticationProvider(daoAuthenticationProvider)
            // CSRF is kept for browser forms. /api/** is exempt because recipient endpoints are
            // called from a local message.html (origin "null") where no CSRF token can exist;
            // those endpoints are protected by unguessable tokens instead (decision D11).
            .csrf(csrf -> csrf.ignoringRequestMatchers("/api/**"))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/login", "/register", "/verify-email", "/reset-password", "/reset-password/**",
                    "/api/access-requests/**", "/api/abuse-reports", "/access/**",
                    "/css/**", "/js/**", "/images/**", "/actuator/health/**", "/.well-known/**").permitAll()
                .requestMatchers("/actuator/**").hasRole("ADMIN")
                .anyRequest().authenticated()
            )
            .formLogin(form -> form
                .loginPage("/login")
                .successHandler(totpSuccessHandler)
                .failureUrl("/login?error")
                .permitAll())
            .logout(logout -> logout.logoutSuccessUrl("/login?logout").permitAll())
            .addFilterAfter(totpEnforcementFilter,
                org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter.class)
            .headers(headers -> headers
                .contentSecurityPolicy(csp -> csp.policyDirectives(
                    "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"))
                .referrerPolicy(ref -> ref.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER))
                .httpStrictTransportSecurity(hsts -> hsts
                    .includeSubDomains(true)
                    .maxAgeInSeconds(31_536_000))
                .contentTypeOptions(Customizer.withDefaults())
                .frameOptions(frame -> frame.deny())
            );

        if (registrations.getIfAvailable() != null) {
            http.oauth2Login(oauth -> {
                oauth.loginPage("/login").successHandler(totpSuccessHandler);
                if (oauth2UserService.getIfAvailable() != null) {
                    oauth.userInfoEndpoint(u -> u.userService(oauth2UserService.getObject()));
                }
            });
        }
        return http.build();
    }
}
