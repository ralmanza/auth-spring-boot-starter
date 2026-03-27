package dev.ctlabs.starter.auth.application.dto;

public record SocialUserData(
        String providerId,
        String email,
        String firstName,
        String lastName,
        String avatarUrl
) {}