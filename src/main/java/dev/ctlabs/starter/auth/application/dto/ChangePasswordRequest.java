package dev.ctlabs.starter.auth.application.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request DTO for changing the password of an authenticated user.
 */
public record ChangePasswordRequest(
    String currentPassword,

    @NotBlank(message = "New password is required")
    String newPassword,

    String reauthToken
) {}