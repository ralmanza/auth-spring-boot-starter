package dev.ctlabs.quickstart;

import org.springframework.stereotype.Service;
import dev.ctlabs.starter.auth.application.dto.SocialUserData;
import dev.ctlabs.starter.auth.application.service.SocialProviderService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class DelegatingSocialProviderService implements SocialProviderService {
    private List<SocialIdentityResolver> identityResolver;

    public DelegatingSocialProviderService(List<SocialIdentityResolver> identyStrategies) {
        this.identityResolver = identyStrategies;
    }

    @Override
    public SocialUserData exchangeCodeForUserData(String provider, String code) {
        return identityResolver.stream()
                .filter(strategy -> strategy.supports(provider))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unsupported provider: " + provider))
                .exchangeCodeForUserData(code);
    }
}
