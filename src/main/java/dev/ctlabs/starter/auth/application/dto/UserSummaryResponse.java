package dev.ctlabs.starter.auth.application.dto;

import java.util.UUID;

public record UserSummaryResponse(
        UUID id,
        String email,
        String firstName,
        String lastName,
        String avatarUrl
) {
}