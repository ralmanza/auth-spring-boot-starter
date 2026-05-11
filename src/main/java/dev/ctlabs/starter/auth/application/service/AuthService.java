package dev.ctlabs.starter.auth.application.service;

import dev.ctlabs.starter.auth.application.dto.AuthResponse;
import dev.ctlabs.starter.auth.application.dto.ChangePasswordRequest;
import dev.ctlabs.starter.auth.application.dto.ForgotPasswordRequest;
import dev.ctlabs.starter.auth.application.dto.LoginRequest;
import dev.ctlabs.starter.auth.application.dto.LogoutRequest;
import dev.ctlabs.starter.auth.application.dto.MessageResponse;
import dev.ctlabs.starter.auth.application.dto.RefreshTokenRequest;
import dev.ctlabs.starter.auth.application.dto.RegisterRequest;
import dev.ctlabs.starter.auth.application.dto.ResendVerificationRequest;
import dev.ctlabs.starter.auth.application.dto.ResetPasswordRequest;
import dev.ctlabs.starter.auth.application.dto.SessionInfo;
import dev.ctlabs.starter.auth.application.dto.SocialUserData;
import dev.ctlabs.starter.auth.application.dto.UserProfileResponse;
import dev.ctlabs.starter.auth.application.dto.UserSummaryResponse;
import dev.ctlabs.starter.auth.application.dto.VerifyEmailRequest;
import dev.ctlabs.starter.auth.application.dto.VerifyPasswordRequest;
import dev.ctlabs.starter.auth.application.dto.VerifyPhoneRequest;
import dev.ctlabs.starter.auth.autoconfigure.AuthProperties;
import dev.ctlabs.starter.auth.domain.model.AuditLog;
import dev.ctlabs.starter.auth.domain.model.Permission;
import dev.ctlabs.starter.auth.domain.model.Profile;
import dev.ctlabs.starter.auth.domain.model.RefreshToken;
import dev.ctlabs.starter.auth.domain.model.Role;
import dev.ctlabs.starter.auth.domain.model.SocialAccount;
import dev.ctlabs.starter.auth.domain.model.User;
import dev.ctlabs.starter.auth.domain.model.VerificationCode;
import dev.ctlabs.starter.auth.domain.repository.AuditLogRepository;
import dev.ctlabs.starter.auth.domain.repository.RefreshTokenRepository;
import dev.ctlabs.starter.auth.domain.repository.RoleRepository;
import dev.ctlabs.starter.auth.domain.repository.SocialAccountRepository;
import dev.ctlabs.starter.auth.domain.repository.UserRepository;
import dev.ctlabs.starter.auth.domain.repository.VerificationCodeRepository;
import dev.ctlabs.starter.auth.infrastructure.security.JwtService;
import dev.ctlabs.starter.auth.infrastructure.service.EmailService;
import dev.ctlabs.starter.auth.infrastructure.service.PhoneService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.UUID;

/**
 * Service for authentication operations.
 * Handles login, registration, verification, password reset, and token management.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final VerificationCodeRepository verificationCodeRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final SocialAccountRepository socialAccountRepository;
    private final AuditLogRepository auditLogRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;
    private final EmailService emailService;
    private final PhoneService phoneService;
    private final AuthProperties authProperties;

    /**
     * Authenticates a user based on login request.
     *
     * @param request        The login request containing username and password.
     * @param servletRequest The HTTP servlet request to extract device info and IP.
     * @return An {@link AuthResponse} containing the JWT and refresh token.
     */
    public AuthResponse login(LoginRequest request, HttpServletRequest servletRequest) {
        String identifier = request.username();

        if (identifier == null || identifier.isBlank()) {
            throw new IllegalArgumentException("Email or phone number must be provided for login.");
        }

        if (identifier.contains("@")) {
            identifier = identifier.trim().toLowerCase();
        }

        log.info("Login attempt for user: {}", identifier);
        try {
            var authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(identifier, request.password()));
            var userDetails = (UserDetails) authentication.getPrincipal();

            final String finalIdentifier = identifier;
            User user = userRepository
                    .findByEmail(finalIdentifier)
                    .or(() -> userRepository.findByPhoneNumber(finalIdentifier))
                    .orElseThrow(() -> new IllegalArgumentException("User not found"));

            logAudit(user.getId(), "LOGIN_SUCCESS", servletRequest);
            AuthResponse authResponse = generateAuthResponse(user, userDetails, servletRequest);

            log.info("User authenticated successfully: {}", identifier);
            return authResponse;
        } catch (AuthenticationException e) {
            logAudit(null, "LOGIN_FAILURE", servletRequest);
            throw e;
        }
    }

    /**
     * Registers a new user.
     *
     * @param request        The registration request containing user details.
     * @param servletRequest The HTTP request for metadata.
     * @return An {@link AuthResponse} requiring verification.
     */
    @Transactional
    public MessageResponse register(RegisterRequest request, HttpServletRequest servletRequest) {
        String email = request.email() != null ? request.email().trim().toLowerCase() : null;
        boolean hasEmail = email != null && !email.isBlank();
        boolean hasPhone =
                request.phoneNumber() != null && !request.phoneNumber().isBlank();

        log.info("Registration attempt. Email: {}, Phone: {}", email, request.phoneNumber());

        if (!hasEmail && !hasPhone) {
            throw new IllegalArgumentException("At least one contact method (email or phone) must be provided.");
        }

        if (hasEmail && userRepository.findByEmail(email).isPresent()) {
            throw new IllegalArgumentException("Email is already registered");
        }

        if (hasPhone) {
            if (!request.phoneNumber().matches("^\\+[1-9]\\d{1,14}$")) {
                throw new IllegalArgumentException("Phone number must be in E.164 format (e.g. +59170712345)");
            }
            if (userRepository.findByPhoneNumber(request.phoneNumber()).isPresent()) {
                throw new IllegalArgumentException("Phone number is already registered");
            }
        }

        User user = new User();
        user.setEmail(email);
        user.setPhoneNumber(request.phoneNumber());
        user.setPassword(passwordEncoder.encode(request.password()));
        user.setStatus("active");

        Profile profile = new Profile();
        profile.setFirstName(request.firstName());
        profile.setLastName(request.lastName());
        profile.setUser(user);
        user.setProfile(profile);

        String defaultRoleName = authProperties.getDefaultRole();
        Role role = roleRepository.findByName(defaultRoleName).orElseGet(() -> {
            Role newRole = new Role();
            newRole.setName(defaultRoleName);
            return roleRepository.save(newRole);
        });
        user.getRoles().add(role);

        boolean isEmailProviderNone =
                authProperties.getNotifications().getMail().getProvider()
                        == AuthProperties.Notifications.Mail.Provider.NONE;
        if (hasEmail && isEmailProviderNone) {
            user.setEmailVerified(true);
        }

        boolean isPhoneProviderNone =
                authProperties.getNotifications().getPhone().getProvider()
                        == AuthProperties.Notifications.Phone.Provider.NONE;
        if (hasPhone && isPhoneProviderNone) {
            user.setPhoneVerified(true);
        }

        try {
            user = userRepository.save(user);
        } catch (DataIntegrityViolationException e) {
            throw new IllegalArgumentException("User already registered (Email or Phone conflict)");
        }

        if (hasEmail && !isEmailProviderNone) {
            String code = UUID.randomUUID().toString();
            Duration expiration = authProperties.getVerification().getEmailLinkExpiration();
            long minutes = expiration.toMinutes();

            long displayValue = minutes;
            String displayUnit = authProperties.getVerification().getUnitMinutes();
            if (minutes >= 60 && minutes % 60 == 0) {
                displayValue = minutes / 60;
                displayUnit = authProperties.getVerification().getUnitHours();
            }

            createVerificationCode(user, "EMAIL_VERIFICATION", code, expiration);
            emailService.sendVerificationEmail(
                    user.getEmail(), profile.getFirstName(), code, displayValue, displayUnit);
        } else if (hasPhone && !isPhoneProviderNone) {
            String code = String.valueOf(new Random().nextInt(900000) + 100000);
            Duration expiration = authProperties.getVerification().getPhoneCodeExpiration();
            createVerificationCode(user, "PHONE_VERIFICATION", code, expiration);
            phoneService.sendVerificationCode(user.getPhoneNumber(), code);
        }

        log.info("User registered successfully with ID: {}", user.getId());
        logAudit(user.getId(), "USER_REGISTERED", servletRequest);
        return new MessageResponse("User registered.");
    }

    /**
     * Verifies a user's email address.
     *
     * @param request        The email verification request containing email and code.
     * @param servletRequest The HTTP request for metadata.
     * @return An {@link AuthResponse} confirming verification.
     */
    @Transactional
    public MessageResponse verifyEmail(VerifyEmailRequest request, HttpServletRequest servletRequest) {
        String email = request.email();
        if (email != null) {
            email = email.trim().toLowerCase();
        }

        log.info("Verifying email for user: {}", email);

        User user = userRepository
                .findByEmail(email)
                .orElseThrow(() -> new IllegalArgumentException("User not found with the provided email."));

        if (user.isEmailVerified()) {
            return new MessageResponse("Email is already verified.");
        }

        VerificationCode vc = verificationCodeRepository
                .findByUser_IdAndTypeAndCode(user.getId(), "EMAIL_VERIFICATION", request.code())
                .orElseThrow(() -> new IllegalArgumentException("Invalid or expired email verification code."));

        if (vc.getExpiresAt().isBefore(Instant.now())) {
            throw new IllegalArgumentException("Verification code has expired.");
        }

        user.setEmailVerified(true);
        userRepository.save(user);
        verificationCodeRepository.delete(vc);

        logAudit(user.getId(), "EMAIL_VERIFIED", servletRequest);
        log.info("Email verified successfully for user: {}", email);
        return new MessageResponse("Email verified successfully.");
    }

    /**
     * Verifies a user's phone number.
     *
     * @param request        The phone verification request containing phone number and code.
     * @param servletRequest The HTTP request for metadata.
     * @return An {@link AuthResponse} confirming verification.
     */
    @Transactional
    public MessageResponse verifyPhone(VerifyPhoneRequest request, HttpServletRequest servletRequest) {
        log.info("Verifying phone for number: {}", request.phoneNumber());

        User user = userRepository
                .findByPhoneNumber(request.phoneNumber())
                .orElseThrow(() -> new IllegalArgumentException("User not found with the provided phone number."));

        if (user.isPhoneVerified()) {
            return new MessageResponse("Phone is already verified.");
        }

        VerificationCode vc = verificationCodeRepository
                .findByUser_IdAndTypeAndCode(user.getId(), "PHONE_VERIFICATION", request.code())
                .orElseThrow(() -> new IllegalArgumentException("Invalid or expired phone verification code."));

        if (vc.getExpiresAt().isBefore(Instant.now())) {
            throw new IllegalArgumentException("Verification code has expired.");
        }

        user.setPhoneVerified(true);
        userRepository.save(user);
        verificationCodeRepository.delete(vc);

        logAudit(user.getId(), "PHONE_VERIFIED", servletRequest);
        log.info("Phone verified successfully for user: {}", request.phoneNumber());
        return new MessageResponse("Phone verified successfully.");
    }

    /**
     * Resends a verification code to the user.
     * The channel (email or phone) must be explicitly specified.
     * Deletes any existing verification code and generates a new one.
     *
     * @param request        The resend verification request containing username and channel.
     * @param servletRequest The HTTP request for metadata.
     * @return A message response confirming the code has been sent.
     */
    @Transactional
    public MessageResponse resendVerification(ResendVerificationRequest request, HttpServletRequest servletRequest) {
        String identifier = request.username();
        log.info("Resend verification code requested for: {}", identifier);

        String channel = request.channel();

        if (identifier == null || identifier.isBlank()) {
            throw new IllegalArgumentException("Username is required");
        }

        if (identifier.contains("@")) {
            identifier = identifier.trim().toLowerCase();
        }

        final String finalIdentifier = identifier;

        User user = userRepository.findByEmail(finalIdentifier)
                .or(() -> userRepository.findByPhoneNumber(finalIdentifier))
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        Profile profile = user.getProfile();
        boolean isEmail = "email".equalsIgnoreCase(channel);

        if (isEmail && (user.getEmail() == null || user.getEmail().isBlank())) {
            throw new IllegalArgumentException("User does not have an email address");
        }

        if (!isEmail && (user.getPhoneNumber() == null || user.getPhoneNumber().isBlank())) {
            throw new IllegalArgumentException("User does not have a phone number");
        }

        if (isEmail && user.isEmailVerified()) {
            throw new IllegalArgumentException("Email is already verified");
        }

        if (!isEmail && user.isPhoneVerified()) {
            throw new IllegalArgumentException("Phone number is already verified");
        }

        boolean isEmailProviderNone = authProperties.getNotifications().getMail().getProvider()
                == AuthProperties.Notifications.Mail.Provider.NONE;
        boolean isPhoneProviderNone = authProperties.getNotifications().getPhone().getProvider()
                == AuthProperties.Notifications.Phone.Provider.NONE;

        if (isEmail && isEmailProviderNone) {
            throw new IllegalArgumentException("Email verification is not enabled");
        }

        if (!isEmail && isPhoneProviderNone) {
            throw new IllegalArgumentException("Phone verification is not enabled");
        }

        String verificationType = isEmail ? "EMAIL_VERIFICATION" : "PHONE_VERIFICATION";
        verificationCodeRepository.deleteByUser_IdAndType(user.getId(), verificationType);

        if (isEmail) {
            String code = UUID.randomUUID().toString();
            Duration expiration = authProperties.getVerification().getEmailLinkExpiration();
            long minutes = expiration.toMinutes();

            long displayValue = minutes;
            String displayUnit = authProperties.getVerification().getUnitMinutes();
            if (minutes >= 60 && minutes % 60 == 0) {
                displayValue = minutes / 60;
                displayUnit = authProperties.getVerification().getUnitHours();
            }

            createVerificationCode(user, "EMAIL_VERIFICATION", code, expiration);
            emailService.sendVerificationEmail(
                    user.getEmail(), profile.getFirstName(), code, displayValue, displayUnit);

            logAudit(user.getId(), "VERIFICATION_RESENT", servletRequest);
            log.info("Email verification code resent to: {}", user.getEmail());
            return new MessageResponse("A new verification code has been sent to your email.");
        } else {
            String code = String.valueOf(new Random().nextInt(900000) + 100000);
            Duration expiration = authProperties.getVerification().getPhoneCodeExpiration();

            logAudit(user.getId(), "VERIFICATION_RESENT", servletRequest);
            createVerificationCode(user, "PHONE_VERIFICATION", code, expiration);
            phoneService.sendVerificationCode(user.getPhoneNumber(), code);

            log.info("Phone verification code resent to: {}", user.getPhoneNumber());
            return new MessageResponse("A new verification code has been sent to your phone.");
        }
    }

    /**
     * Initiates the forgot password process.
     *
     * @param request        The forgot password request containing the username.
     * @param servletRequest The HTTP request for metadata.
     * @return An {@link AuthResponse} indicating the code has been sent.
     */
    @Transactional
    public MessageResponse forgotPassword(ForgotPasswordRequest request, HttpServletRequest servletRequest) {
        String identifier = request.username();
        if (identifier != null && identifier.contains("@")) {
            identifier = identifier.trim().toLowerCase();
        }

        log.info("Forgot password request initiated for: {}", identifier);

        final String finalIdentifier = identifier;
        User user = userRepository
                .findByEmail(finalIdentifier)
                .or(() -> userRepository.findByPhoneNumber(finalIdentifier))
                .orElseThrow(() -> new IllegalArgumentException("User not found."));

        String resetCode;
        Duration expiration;

        if (user.getEmail() != null) {
            resetCode = UUID.randomUUID().toString();
            expiration = authProperties.getVerification().getEmailLinkExpiration();
            long minutes = expiration.toMinutes();

            long displayValue = minutes;
            String displayUnit = authProperties.getVerification().getUnitMinutes();
            if (minutes >= 60 && minutes % 60 == 0) {
                displayValue = minutes / 60;
                displayUnit = authProperties.getVerification().getUnitHours();
            }

            if (authProperties.getNotifications().getMail().getProvider()
                    != AuthProperties.Notifications.Mail.Provider.NONE) {
                emailService.sendPasswordResetEmail(
                        user.getEmail(), user.getProfile().getFirstName(), resetCode, displayValue, displayUnit);
            }
        } else {
            resetCode = String.valueOf(new Random().nextInt(900000) + 100000);
            expiration = authProperties.getVerification().getPhoneCodeExpiration();

            if (authProperties.getNotifications().getPhone().getProvider()
                    != AuthProperties.Notifications.Phone.Provider.NONE) {
                phoneService.sendVerificationCode(user.getPhoneNumber(), resetCode);
            }
        }

        createVerificationCode(user, "PASSWORD_RESET", resetCode, expiration);

        logAudit(user.getId(), "PASSWORD_RESET_REQUESTED", servletRequest);
        log.info("Password reset code sent successfully to: {}", identifier);
        return new MessageResponse("Password reset code sent.");
    }

    /**
     * Resets the user's password.
     *
     * @param request        The reset password request containing username, code, and new
     *                       password.
     * @param servletRequest The HTTP request for metadata.
     * @return An {@link AuthResponse} confirming the password reset.
     */
    @Transactional
    public MessageResponse resetPassword(ResetPasswordRequest request, HttpServletRequest servletRequest) {
        String identifier = request.username();
        if (identifier != null && identifier.contains("@")) {
            identifier = identifier.trim().toLowerCase();
        }

        log.info("Attempting password reset for user: {}", identifier);

        final String finalIdentifier = identifier;
        User user = userRepository
                .findByEmail(finalIdentifier)
                .or(() -> userRepository.findByPhoneNumber(finalIdentifier))
                .orElseThrow(() -> new IllegalArgumentException("User not found."));

        VerificationCode vc = verificationCodeRepository
                .findByUser_IdAndTypeAndCode(user.getId(), "PASSWORD_RESET", request.code())
                .orElseThrow(() -> new IllegalArgumentException("Invalid or expired reset code."));

        if (vc.getExpiresAt().isBefore(Instant.now())) {
            throw new IllegalArgumentException("Reset code has expired.");
        }

        user.setPassword(passwordEncoder.encode(request.newPassword()));
        userRepository.save(user);

        verificationCodeRepository.delete(vc);

        refreshTokenRepository.deleteByUser_Id(user.getId());

        logAudit(user.getId(), "PASSWORD_CHANGED", servletRequest);
        log.info("Password reset successfully for user: {}", identifier);
        return new MessageResponse("Password reset successfully.");
    }

    /**
     * Verifies current password and generates a short-lived re-auth token.
     * First step in password change.
     */
    @Transactional
    public String verifyCurrentPassword(String identifier, VerifyPasswordRequest request, HttpServletRequest servletRequest) {
        log.info("Verifying current password for user: {}", identifier);

        User user = userRepository.findByEmail(identifier)
                .or(() -> userRepository.findByPhoneNumber(identifier))
                .orElseThrow(() -> new IllegalArgumentException("User not found."));

        if (!passwordEncoder.matches(request.password(), user.getPassword())) {
            logAudit(user.getId(), "REAUTH_FAILURE", servletRequest);
            throw new IllegalArgumentException("Invalid password.");
        }

        String reauthToken = UUID.randomUUID().toString();
        createVerificationCode(user, "REAUTH_TOKEN", reauthToken, Duration.ofMinutes(2));

        log.info("Password verified successfully, re-auth token generated for user: {}", identifier);
        logAudit(user.getId(), "REAUTH_SUCCESS", servletRequest);
        return reauthToken;
    }

    /**
     * Changes the password for an authenticated user.
     *
     * @param identifier     The authenticated user's identifier (email or phone).
     * @param request        The change password request.
     * @param servletRequest The HTTP request for metadata.
     * @return A message response confirming the change.
     */
    @Transactional
    public MessageResponse changePassword(String identifier, ChangePasswordRequest request, HttpServletRequest servletRequest) {
        log.info("Password change attempt for user: {}", identifier);

        User user = userRepository.findByEmail(identifier)
                .or(() -> userRepository.findByPhoneNumber(identifier))
                .orElseThrow(() -> new IllegalArgumentException("User not found."));

        if (request.reauthToken() != null && !request.reauthToken().isBlank()) {
            VerificationCode vc = verificationCodeRepository
                    .findByUser_IdAndTypeAndCode(user.getId(), "REAUTH_TOKEN", request.reauthToken())
                    .orElseThrow(() -> new IllegalArgumentException("Invalid or expired re-authentication token."));

            if (vc.getExpiresAt().isBefore(Instant.now())) {
                throw new IllegalArgumentException("Re-authentication token has expired.");
            }
            verificationCodeRepository.delete(vc);
        } else if (request.currentPassword() != null) {
            if (!passwordEncoder.matches(request.currentPassword(), user.getPassword())) {
                throw new IllegalArgumentException("Invalid current password.");
            }
        } else {
            throw new IllegalArgumentException("Current password or re-authentication token is required.");
        }

        user.setPassword(passwordEncoder.encode(request.newPassword()));
        userRepository.save(user);

        refreshTokenRepository.deleteByUser_Id(user.getId());

        logAudit(user.getId(), "PASSWORD_CHANGED", servletRequest);
        log.info("Password changed successfully for user: {}", identifier);
        return new MessageResponse("Password updated successfully.");
    }

    /**
     * Refreshes the access token using a refresh token.
     *
     * @param request        The refresh token request.
     * @param servletRequest The HTTP request for metadata.
     * @return An {@link AuthResponse} containing the new access token.
     */
    @Transactional
    public AuthResponse refreshToken(RefreshTokenRequest request, HttpServletRequest servletRequest) {
        String compositeToken = request.refreshToken();

        log.info("Access token refresh requested");

        if (compositeToken == null || !compositeToken.contains(":")) {
            throw new IllegalArgumentException("Invalid refresh token format");
        }

        String[] parts = compositeToken.split(":");
        UUID tokenId = UUID.fromString(parts[0]);
        String rawToken = parts[1];

        RefreshToken tokenEntity = refreshTokenRepository
                .findById(tokenId)
                .orElseThrow(() -> new IllegalArgumentException("Refresh token not found"));

        if (tokenEntity.getRevokedAt() != null) {
            throw new IllegalArgumentException("Refresh token has been revoked");
        }

        if (tokenEntity.getExpiresAt().isBefore(Instant.now())) {
            throw new IllegalArgumentException("Refresh token expired");
        }

        if (!passwordEncoder.matches(rawToken, tokenEntity.getTokenHash())) {
            throw new IllegalArgumentException("Invalid refresh token");
        }

        User user = tokenEntity.getUser();
        if (!"active".equalsIgnoreCase(user.getStatus())) {
            throw new IllegalArgumentException("User is not active");
        }

        UserDetails userDetails = new org.springframework.security.core.userdetails.User(
                user.getEmail() != null ? user.getEmail() : user.getPhoneNumber(),
                user.getPassword() != null ? user.getPassword() : "",
                true,
                true,
                true,
                true,
                Collections.emptyList());

        Map<String, Object> extraClaims = new HashMap<>();
        extraClaims.put("roles", user.getRoles().stream().map(Role::getName).toList());
        extraClaims.put(
                "permissions",
                user.getRoles().stream()
                        .flatMap(role -> role.getPermissions().stream())
                        .map(Permission::getSlug)
                        .distinct()
                        .toList());
        extraClaims.put("userId", user.getId().toString());
        String newJwt = jwtService.generateToken(extraClaims, userDetails);
        logAudit(user.getId(), "TOKEN_REFRESH", servletRequest);
        log.info("Access token refreshed successfully for user: {}", user.getEmail() != null ? user.getEmail() : user.getPhoneNumber());
        return new AuthResponse(newJwt, null);
    }

    /**
     * Retrieves all active sessions (refresh tokens) for a specific user.
     * Useful for showing a "Where you're logged in" list.
     *
     * @param userId The ID of the user.
     * @return A list of active session information.
     */
    @Transactional(readOnly = true)
    public List<SessionInfo> getActiveSessions(UUID userId) {
        log.info("Fetching active sessions for user ID: {}", userId);
        return refreshTokenRepository.findAllByUser_Id(userId).stream()
                .filter(token ->
                        token.getRevokedAt() == null && token.getExpiresAt().isAfter(Instant.now()))
                .map(token -> new SessionInfo(
                        token.getId(),
                        token.getDeviceInfo(),
                        token.getIpAddress(),
                        token.getCreatedAt(),
                        token.getExpiresAt()))
                .toList();
    }

    /**
     * Revokes a specific session (refresh token) by ID.
     * Useful for a "Log out from this device" button.
     *
     * @param sessionId The ID of the session to revoke.
     * @param userId    The ID of the user who owns the session.
     */
    @Transactional
    public void revokeSession(UUID sessionId, UUID userId) {
        log.info("Revoking session ID: {} for user ID: {}", sessionId, userId);

        RefreshToken token = refreshTokenRepository
                .findById(sessionId)
                .orElseThrow(() -> new IllegalArgumentException("Session not found"));

        if (!token.getUser().getId().equals(userId)) {
            throw new IllegalArgumentException("Session does not belong to user");
        }

        refreshTokenRepository.delete(token);
        log.info("Session ID: {} successfully revoked", sessionId);
    }

    /**
     * Handles Social Login (e.g. Google, GitHub).
     * Links the social account to an existing user or creates a new one.
     *
     * @param provider The provider name (e.g., "google").
     * @param userData The user data retrieved from the social provider.
     * @param request  The HTTP request for metadata.
     * @return AuthResponse with JWT tokens.
     */
    @Transactional
    public AuthResponse socialLogin(String provider, SocialUserData userData, HttpServletRequest request) {
        log.info("Social login attempt with provider: {} for email: {}", provider, userData.email());

        return socialAccountRepository.findByProviderAndProviderId(provider, userData.providerId())
                .map(socialAccount -> {
                    log.info("Social login existing user: {}", userData.email());
                    User user = socialAccount.getUser();
                    updateProfileFromSocial(user.getProfile(), userData, request);
                    logAudit(user.getId(), "LOGIN_SUCCESS", request);
                    return generateAuthResponseForSocial(user, request);
                })
                .orElseGet(() -> {
                    User user = userRepository.findByEmail(userData.email())
                            .map(existingUser -> {
                                updateProfileFromSocial(existingUser.getProfile(), userData, request);
                                return existingUser;
                            })
                            .orElseGet(() -> {
                                log.info("Social login registering new user: {}", userData.email());
                                User newUser = new User();
                                newUser.setEmail(userData.email());
                                newUser.setStatus("active");
                                newUser.setEmailVerified(true);

                                String defaultRoleName = authProperties.getDefaultRole();
                                Role defaultRole = roleRepository.findByName(defaultRoleName).orElseGet(() -> {
                                    Role newRole = new Role();
                                    newRole.setName(defaultRoleName);
                                    return roleRepository.save(newRole);
                                });
                                newUser.getRoles().add(defaultRole);

                                Profile profile = new Profile();
                                profile.setFirstName(userData.firstName());
                                profile.setLastName(userData.lastName());
                                profile.setAvatarUrl(userData.avatarUrl());
                                newUser.setProfile(profile);
                                profile.setUser(newUser);

                                return userRepository.save(newUser);
                            });

                    SocialAccount socialAccount = new SocialAccount();
                    socialAccount.setUser(user);
                    socialAccount.setProvider(provider);
                    socialAccount.setProviderId(userData.providerId());
                    socialAccountRepository.save(socialAccount);

                    logAudit(user.getId(), "SOCIAL_LOGIN_LINKED", request);
                    log.info("Social account linked and user authenticated: {}", userData.email());
                    return generateAuthResponseForSocial(user, request);
                });
    }

    private void updateProfileFromSocial(Profile profile, SocialUserData userData, HttpServletRequest request) {
        if (profile == null) return;

        if (userData.firstName() != null) profile.setFirstName(userData.firstName());
        if (userData.lastName() != null) profile.setLastName(userData.lastName());
        if (userData.avatarUrl() != null) profile.setAvatarUrl(userData.avatarUrl());
        logAudit(profile.getUser().getId(), "PROFILE_UPDATED_FROM_SOCIAL", request);
    }

    private AuthResponse generateAuthResponseForSocial(User user, HttpServletRequest request) {
        if (!"active".equalsIgnoreCase(user.getStatus())) {
            throw new IllegalArgumentException("User is not active");
        }
        UserDetails userDetails = new org.springframework.security.core.userdetails.User(
                user.getEmail(), "", true, true, true, true, Collections.emptyList()
        );
        return generateAuthResponse(user, userDetails, request);
    }

    private AuthResponse generateAuthResponse(User user, UserDetails userDetails, HttpServletRequest servletRequest) {
        Map<String, Object> extraClaims = new HashMap<>();
        extraClaims.put("roles", user.getRoles().stream().map(Role::getName).toList());
        extraClaims.put(
                "permissions",
                user.getRoles().stream()
                        .flatMap(role -> role.getPermissions().stream())
                        .map(Permission::getSlug)
                        .distinct()
                        .toList());
        extraClaims.put("userId", user.getId().toString());
        var jwt = jwtService.generateToken(extraClaims, userDetails);

        String rawRefreshToken = UUID.randomUUID().toString();
        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setUser(user);
        refreshToken.setTokenHash(passwordEncoder.encode(rawRefreshToken));
        refreshToken.setExpiresAt(Instant.now().plus(authProperties.getRefreshToken().getExpiration()));
        refreshToken.setDeviceInfo(servletRequest.getHeader("User-Agent"));
        refreshToken.setIpAddress(servletRequest.getRemoteAddr());
        refreshToken = refreshTokenRepository.save(refreshToken);

        String compositeToken = refreshToken.getId().toString() + ":" + rawRefreshToken;
        return new AuthResponse(jwt, compositeToken);
    }

    private void logAudit(UUID userId, String eventType, HttpServletRequest request) {
        AuditLog auditLog = new AuditLog();
        auditLog.setUserId(userId);
        auditLog.setEventType(eventType);
        if (request != null) {
            auditLog.setIpAddress(request.getRemoteAddr());
            auditLog.setUserAgent(request.getHeader("User-Agent"));
        }
        auditLogRepository.save(auditLog);
    }

    /**
     * Logs out the user by deleting the specified refresh token.
     * This invalidates only the session associated with the provided refresh token.
     *
     * @param request        The logout request containing the refresh token to invalidate.
     * @param servletRequest The HTTP request for metadata.
     * @return A message response confirming logout.
     */
    @Transactional
    public MessageResponse logout(LogoutRequest request, HttpServletRequest servletRequest) {
        String compositeToken = request.refreshToken();

        log.info("Logout attempt with refresh token");

        if (compositeToken == null || !compositeToken.contains(":")) {
            throw new IllegalArgumentException("Invalid refresh token format");
        }

        String[] parts = compositeToken.split(":");
        UUID tokenId = UUID.fromString(parts[0]);
        String rawToken = parts[1];

        RefreshToken tokenEntity = refreshTokenRepository
                .findById(tokenId)
                .orElseThrow(() -> new IllegalArgumentException("Refresh token not found"));

        if (!passwordEncoder.matches(rawToken, tokenEntity.getTokenHash())) {
            throw new IllegalArgumentException("Invalid refresh token");
        }

        User user = tokenEntity.getUser();
        refreshTokenRepository.delete(tokenEntity);

        logAudit(user.getId(), "LOGOUT", servletRequest);
        return new MessageResponse("Logout successful.");
    }

    private void createVerificationCode(User user, String type, String code, Duration duration) {
        VerificationCode vc = new VerificationCode();
        vc.setUser(user);
        vc.setType(type);
        vc.setCode(code);
        vc.setExpiresAt(Instant.now().plus(duration));
        verificationCodeRepository.save(vc);
    }

    /**
     * Retrieves the profile information for a given user identifier (email or phone number).
     *
     * @param identifier The email or phone number of the logged-in user.
     * @return A UserProfileResponse containing the user's details.
     */
    /**
     * Retrieves a simplified version of the user profile.
     */
    @Transactional(readOnly = true)
    public UserSummaryResponse getUserSummary(String identifier) {
        log.info("Fetching user summary for identifier: {}", identifier);

        User user = userRepository.findByEmail(identifier)
                .or(() -> userRepository.findByPhoneNumber(identifier))
                .orElseThrow(() -> new IllegalArgumentException("User not found."));

        Profile profile = user.getProfile();
        return new UserSummaryResponse(
                user.getId(),
                user.getEmail(),
                profile != null ? profile.getFirstName() : null,
                profile != null ? profile.getLastName() : null,
                profile != null ? profile.getAvatarUrl() : null
        );
    }

    @Transactional(readOnly = true)
    public UserProfileResponse getUserProfile(String identifier) {
        log.info("Fetching full user profile for identifier: {}", identifier);

        User user = userRepository.findByEmail(identifier)
                .or(() -> userRepository.findByPhoneNumber(identifier))
                .orElseThrow(() -> new IllegalArgumentException("User not found."));

        Profile profile = user.getProfile();

        List<String> roles = user.getRoles().stream().map(Role::getName).toList();
        List<String> permissions = user.getRoles().stream()
                .flatMap(role -> role.getPermissions().stream())
                .map(Permission::getSlug)
                .distinct()
                .toList();

        List<String> linkedProviders = socialAccountRepository.findAllByUser(user)
                .stream()
                .map(SocialAccount::getProvider)
                .toList();

        return new UserProfileResponse(
                user.getId(), user.getEmail(), user.getPhoneNumber(),
                profile != null ? profile.getFirstName() : null,
                profile != null ? profile.getLastName() : null,
                profile != null ? profile.getAvatarUrl() : null,
                user.getStatus(),
                user.isEmailVerified(),
                user.isPhoneVerified(),
                roles,
                permissions,
                profile != null ? profile.getMetadata() : Map.of(),
                linkedProviders,
                user.getCreatedAt());
    }
}
