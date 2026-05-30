package dev.ctlabs.quickstart.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

public record GithubResponse() {
    public record TokenResponse(
            @JsonProperty("access_token") String accessToken,
            @JsonProperty("token_type") String tokenType,
            String scope
    ) {}

    public record UserResponse(
            String id,
            String name,
            String login,
            @JsonProperty("avatar_url") String avatarUrl,
            String email
    ) {}

    public record EmailResponse(
            String email,
            String visibility,
            Boolean primary
    ) {}
}
