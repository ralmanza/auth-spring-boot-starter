package dev.ctlabs.quickstart;

import dev.ctlabs.starter.auth.application.dto.SocialUserData;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;

import java.util.List;

@Component
public class GithubSocialIdentityResolver implements SocialIdentityResolver {
    @Value("${github.client-id}")
    private String clientId;
    @Value("${github.client-secret}")
    private String clientSecret;
    @Value("${github.redirect-uri}")
    private String redirectUri;
    private final RestClient restClient = RestClient.create();

    @Override
    public boolean supports(String provider) {
        return "github".equalsIgnoreCase(provider);
    }

    @Override
    public SocialUserData exchangeCodeForUserData(String code) {
        MultiValueMap<String, String> bodyParams = new LinkedMultiValueMap<>();
        bodyParams.add("client_id", clientId);
        bodyParams.add("client_secret", clientSecret);
        bodyParams.add("code", code);
        bodyParams.add("redirect_uri", redirectUri);

        GithubResponse.TokenResponse tokenResponse = restClient.post()
                .uri("https://github.com/login/oauth/access_token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .accept(MediaType.APPLICATION_JSON)
                .body(bodyParams)
                .retrieve()
                .body(GithubResponse.TokenResponse.class);

        if (tokenResponse == null || tokenResponse.accessToken() == null) {
            throw new RuntimeException("Failed to retrieve access token from Github");
        }
        String bearerToken = "Bearer " + tokenResponse.accessToken();
        GithubResponse.UserResponse userData = restClient.get()
                .uri("https://api.github.com/user")
                .header(HttpHeaders.AUTHORIZATION, bearerToken)
                .retrieve()
                .body(GithubResponse.UserResponse.class);
        if (userData == null) {
            throw new RuntimeException("Failed to retrieve user data from Github");
        }

        String firstName = userData.name() != null && !userData.name().isEmpty() ? userData.name() : userData.login();
        String email = userData.email();

        if (email == null || email.isEmpty()) {
            List<GithubResponse.EmailResponse> list = restClient.get()
                    .uri("https://api.github.com/user/emails")
                    .header(HttpHeaders.AUTHORIZATION, bearerToken)
                    .retrieve()
                    .body(new ParameterizedTypeReference<List<GithubResponse.EmailResponse>>() {});
            email = list.stream()
                    .filter(GithubResponse.EmailResponse::primary)
                    .map(GithubResponse.EmailResponse::email)
                    .findFirst()
                    .orElse(null);
        }

        return new SocialUserData(
                userData.id(),
                email,
                firstName,
                null,
                userData.avatarUrl()
        );
    }
}
