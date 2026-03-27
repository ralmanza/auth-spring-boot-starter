package dev.ctlabs.starter.auth.infrastructure.service.social;

import dev.ctlabs.starter.auth.application.dto.SocialUserData;
import dev.ctlabs.starter.auth.application.service.SocialProviderService;
import lombok.extern.slf4j.Slf4j;

@Slf4j
public class NoOpSocialProviderService implements SocialProviderService {

    @Override
    public SocialUserData exchangeCodeForUserData(String provider, String code) {
        log.warn("USING INSECURE SOCIAL LOGIN. No SocialProviderService bean found. Assuming token contains raw data for testing.");
        throw new UnsupportedOperationException("You must implement SocialProviderService bean to exchange " + provider + " codes.");
    }
}