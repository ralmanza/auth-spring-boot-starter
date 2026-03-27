package dev.ctlabs.starter.auth.application.service;

import dev.ctlabs.starter.auth.application.dto.SocialUserData;

/**
 * Interface to validate tokens with external providers (Google, Facebook, etc.).
 * Implementations should handle the HTTP calls to the provider's API.
 */
public interface SocialProviderService {
    /**
     * Exchanges an authorization code for user data from the provider.
     */
    SocialUserData exchangeCodeForUserData(String provider, String code);
}