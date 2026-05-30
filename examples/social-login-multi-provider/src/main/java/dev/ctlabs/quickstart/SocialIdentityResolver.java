package dev.ctlabs.quickstart;

public interface SocialIdentityResolver {
    boolean supports(String provider);
    SocialUserData exchangeCodeForUserData(String code);
}
