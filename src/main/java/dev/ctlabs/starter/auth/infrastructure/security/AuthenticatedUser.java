package dev.ctlabs.starter.auth.infrastructure.security;

import java.util.List;
import java.util.UUID;

public record AuthenticatedUser(
        UUID id,
        String email,
        List<String> roles,
        List<String> permissions
) {
    public boolean hasRole(String role) {
        if (role == null) return false;
        String roleToCheck = role.startsWith("ROLE_") ? role : "ROLE_" + role;
        return roles.stream()
                .anyMatch(r -> r.equalsIgnoreCase(roleToCheck) || r.equalsIgnoreCase(role));
    }
}
