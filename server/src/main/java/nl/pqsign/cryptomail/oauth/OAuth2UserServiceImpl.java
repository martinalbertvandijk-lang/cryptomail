package nl.pqsign.cryptomail.oauth;

import nl.pqsign.cryptomail.user.UserRecord;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;

@Service
public class OAuth2UserServiceImpl implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {

    private final DefaultOAuth2UserService delegate = new DefaultOAuth2UserService();
    private final OAuthIdentityService identities;

    public OAuth2UserServiceImpl(OAuthIdentityService identities) {
        this.identities = identities;
    }

    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        OAuth2User oauthUser = delegate.loadUser(userRequest);
        String provider = userRequest.getClientRegistration().getRegistrationId();
        String email = oauthUser.getAttribute("email");
        Boolean verified = oauthUser.getAttribute("email_verified");
        String name = oauthUser.getAttribute("name");
        UserRecord user = identities.linkOrCreate(provider, oauthUser.getName(), email,
            Boolean.TRUE.equals(verified), name);
        return new DefaultOAuth2User(oauthUser.getAuthorities(), oauthUser.getAttributes(), "email");
    }
}
