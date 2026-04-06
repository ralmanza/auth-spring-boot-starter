package dev.ctlabs.starter.auth.application.dto;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public record UserProfileResponse(
        UUID id,
        String email,
        String phoneNumber,
        String firstName,
        String lastName,
        String avatarUrl,
        String status,
        boolean emailVerified,
        boolean phoneVerified,
        List<String> roles,
        List<String> permissions,
        Map<String, Object> metadata,
        List<String> linkedProviders,
        Instant createdAt
) {
}