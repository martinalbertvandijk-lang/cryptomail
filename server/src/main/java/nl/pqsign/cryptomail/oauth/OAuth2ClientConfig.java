package nl.pqsign.cryptomail.oauth;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import java.util.List;

/**
 * Google/Facebook OAuth2 client. Enabled only with real credentials (env), otherwise the
 * social login buttons stay hidden — a documented placeholder until credentials are supplied.
 */
@Configuration
@ConditionalOnProperty(name = "app.oauth.enabled", havingValue = "true")
public class OAuth2ClientConfig {

    @Bean
    ClientRegistrationRepository clientRegistrationRepository(
            @Value("${app.oauth.google.client-id:}") String googleId,
            @Value("${app.oauth.google.client-secret:}") String googleSecret,
            @Value("${app.oauth.facebook.client-id:}") String facebookId,
            @Value("${app.oauth.facebook.client-secret:}") String facebookSecret) {
        return new InMemoryClientRegistrationRepository(List.of(
            google(googleId, googleSecret),
            facebook(facebookId, facebookSecret)));
    }

    private static ClientRegistration google(String id, String secret) {
        return ClientRegistration.withRegistrationId("google")
            .clientId(id).clientSecret(secret)
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .scope("openid", "profile", "email")
            .authorizationUri("https://accounts.google.com/o/oauth2/v2/auth")
            .tokenUri("https://oauth2.googleapis.com/token")
            .userInfoUri("https://openidconnect.googleapis.com/v1/userinfo")
            .userNameAttributeName("email")
            .jwkSetUri("https://www.googleapis.com/oauth2/v3/certs")
            .clientName("Google")
            .build();
    }

    private static ClientRegistration facebook(String id, String secret) {
        return ClientRegistration.withRegistrationId("facebook")
            .clientId(id).clientSecret(secret)
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .scope("email", "public_profile")
            .authorizationUri("https://www.facebook.com/v19.0/dialog/oauth")
            .tokenUri("https://graph.facebook.com/v19.0/oauth/access_token")
            .userInfoUri("https://graph.facebook.com/me?fields=id,name,email")
            .userNameAttributeName("id")
            .clientName("Facebook")
            .build();
    }
}
