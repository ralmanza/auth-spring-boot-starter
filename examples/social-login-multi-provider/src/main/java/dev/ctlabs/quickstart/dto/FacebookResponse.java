package dev.ctlabs.quickstart.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

public record FacebookResponse() {
    public record TokenResponse(
            @JsonProperty("access_token") String accessToken,
            @JsonProperty("token_type") String tokenType,
            @JsonProperty("token_id")String tokenId
    ) {}

    public record UserResponse(
            String id,
            @JsonProperty("first_name") String firstname,
            @JsonProperty("last_name") String lastname,
            String email
    ) {}
}
