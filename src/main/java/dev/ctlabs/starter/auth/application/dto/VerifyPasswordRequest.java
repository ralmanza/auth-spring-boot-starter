package dev.ctlabs.starter.auth.application.dto;

import jakarta.validation.constraints.NotBlank;

public record VerifyPasswordRequest(
    @NotBlank(message = "Password is required")
    String password
) {}