package dev.ctlabs.quickstart;

import dev.ctlabs.starter.auth.application.dto.SocialUserData;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.util.List;

@Component
public class FacebookSocialIdentityResolver implements SocialIdentityResolver {
    @Value("${facebook.client-id}")
    private String clientId;
    @Value("${facebook.client-secret}")
    private String clientSecret;
    @Value("${facebook.redirect-uri}")
    private String redirectUri;
    private final RestClient restClient;

    public FacebookSocialIdentityResolver() {
        JacksonJsonHttpMessageConverter jacksonConverter = new JacksonJsonHttpMessageConverter();
        jacksonConverter.setSupportedMediaTypes(List.of(
                MediaType.APPLICATION_JSON,
                new MediaType("text", "javascript") // Facebook Graph API compatibility
        ));

        this.restClient = RestClient.builder()
                .configureMessageConverters(client -> {
                    client.registerDefaults();
                    client.withJsonConverter(jacksonConverter);
                })
                .build();
    }

    @Override
    public boolean supports(String provider) {
        return "facebook".equalsIgnoreCase(provider);
    }

    @Override
    public SocialUserData exchangeCodeForUserData(String code) {
        FacebookResponse.TokenResponse tokenResponse = restClient.get()
                .uri(uriBuilder -> uriBuilder
                        .scheme("https")
                        .host("graph.facebook.com")
                        .path("/v25.0/oauth/access_token")
                        .queryParam("client_id", clientId)
                        .queryParam("redirect_uri", redirectUri)
                        .queryParam("client_secret", clientSecret)
                        .queryParam("code", code)
                        .build())
                .retrieve()
                .body(FacebookResponse.TokenResponse.class);

        if (tokenResponse == null || tokenResponse.accessToken() == null) {
            throw new RuntimeException("Failed to retrieve access token from Facebook");
        }
        FacebookResponse.UserResponse userData = restClient.get()
                .uri(uriBuilder -> uriBuilder
                        .scheme("https")
                        .host("graph.facebook.com")
                        .path("/v25.0/me")
                        .queryParam("fields", "id,email,first_name,last_name,picture")
                        .queryParam("access_token", tokenResponse.accessToken())
                        .build())
                .retrieve()
                .body(FacebookResponse.UserResponse.class);
        if (userData == null) {
            throw new RuntimeException("Failed to retrieve user data from Facebook");
        }

        return new SocialUserData(
                userData.id(),
                userData.email(),
                userData.firstname(),
                userData.lastname(),
                null
        );
    }
}
