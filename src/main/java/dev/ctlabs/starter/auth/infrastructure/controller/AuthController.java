package dev.ctlabs.starter.auth.infrastructure.controller;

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
import dev.ctlabs.starter.auth.application.dto.SocialLoginRequest;
import dev.ctlabs.starter.auth.application.dto.SocialUserData;
import dev.ctlabs.starter.auth.application.dto.VerifyEmailRequest;
import dev.ctlabs.starter.auth.application.dto.VerifyPasswordRequest;
import dev.ctlabs.starter.auth.application.dto.VerifyPhoneRequest;
import dev.ctlabs.starter.auth.application.service.AuthService;
import dev.ctlabs.starter.auth.application.service.SocialProviderService;
import dev.ctlabs.starter.auth.infrastructure.service.social.NoOpSocialProviderService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * REST Controller for authentication operations.
 * Exposes endpoints for login, registration, password reset, and verification.
 */
@RestController
@RequestMapping("${ctlabs.auth.base-url:/api/auth}")
public class AuthController {

    private final AuthService authService;
    private final SocialProviderService socialProviderService;

    public AuthController(AuthService authService, ObjectProvider<SocialProviderService> socialProviderService) {
        this.authService = authService;
        this.socialProviderService = socialProviderService.getIfAvailable(NoOpSocialProviderService::new);
    }

    /**
     * Registers a new user.
     *
     * @param request        The registration request.
     * @param servletRequest The HTTP request.
     * @return The authentication response.
     */
    @PostMapping("/register")
    public ResponseEntity<MessageResponse> register(@Valid @RequestBody RegisterRequest request, HttpServletRequest servletRequest) {
        return ResponseEntity.ok(authService.register(request, servletRequest));
    }

    /**
     * Authenticates a user.
     *
     * @param request        The login request.
     * @param servletRequest The HTTP request.
     * @return The authentication response containing tokens.
     */
    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(
            @Valid @RequestBody LoginRequest request, HttpServletRequest servletRequest) {
        return ResponseEntity.ok(authService.login(request, servletRequest));
    }

    /**
     * Authenticates a user via Social Login (e.g., Google, GitHub).
     * Uses the configured {@link SocialProviderService} to validate the token and extract user data.
     *
     * @param request        The social login request containing provider data.
     * @param servletRequest The HTTP request.
     * @return The authentication response containing tokens.
     */
    @PostMapping("/social-login")
    public ResponseEntity<AuthResponse> socialLogin(
            @Valid @RequestBody SocialLoginRequest request, HttpServletRequest servletRequest) {
        SocialUserData userData = socialProviderService.exchangeCodeForUserData(request.provider(), request.code());
        return ResponseEntity.ok(authService.socialLogin(request.provider(), userData, servletRequest));
    }

    /**
     * Refreshes an expired access token.
     *
     * @param request        The refresh token request.
     * @param servletRequest The HTTP request.
     * @return The new authentication response.
     */
    @PostMapping("/refresh-token")
    public ResponseEntity<AuthResponse> refreshToken(@Valid @RequestBody RefreshTokenRequest request, HttpServletRequest servletRequest) {
        return ResponseEntity.ok(authService.refreshToken(request, servletRequest));
    }

    /**
     * Verifies an email address.
     *
     * @param request        The email verification request.
     * @param servletRequest The HTTP request.
     * @return The response confirming verification.
     */
    @PostMapping("/email-verification")
    public ResponseEntity<MessageResponse> verifyEmail(@Valid @RequestBody VerifyEmailRequest request, HttpServletRequest servletRequest) {
        return ResponseEntity.ok(authService.verifyEmail(request, servletRequest));
    }

    /**
     * Verifies a phone number.
     *
     * @param request        The phone verification request.
     * @param servletRequest The HTTP request.
     * @return The response confirming verification.
     */
    @PostMapping("/phone-verification")
    public ResponseEntity<MessageResponse> verifyPhone(@Valid @RequestBody VerifyPhoneRequest request, HttpServletRequest servletRequest) {
        return ResponseEntity.ok(authService.verifyPhone(request, servletRequest));
    }

    /**
     * Resends a verification code to the user.
     * Supports both email and phone number verification.
     *
     * @param request        The resend verification request containing username (email or phone).
     * @param servletRequest The HTTP request.
     * @return The response confirming the code has been resent.
     */
    @PostMapping("/resend-verification")
    public ResponseEntity<MessageResponse> resendVerification(@Valid @RequestBody ResendVerificationRequest request, HttpServletRequest servletRequest) {
        return ResponseEntity.ok(authService.resendVerification(request, servletRequest));
    }

    /**
     * Initiates the password reset process.
     *
     * @param request        The forgot password request.
     * @param servletRequest The HTTP request.
     * @return The response indicating the code has been sent.
     */
    @PostMapping("/forgot-password")
    public ResponseEntity<MessageResponse> forgotPassword(@Valid @RequestBody ForgotPasswordRequest request, HttpServletRequest servletRequest) {
        return ResponseEntity.ok(authService.forgotPassword(request, servletRequest));
    }

    /**
     * Resets the user's password.
     *
     * @param request        The reset password request.
     * @param servletRequest The HTTP request.
     * @return The response confirming the password reset.
     */
    @PostMapping("/reset-password")
    public ResponseEntity<MessageResponse> resetPassword(@Valid @RequestBody ResetPasswordRequest request, HttpServletRequest servletRequest) {
        return ResponseEntity.ok(authService.resetPassword(request, servletRequest));
    }

    /**
     * Step 1 of Password Change: Verifies current password.
     * Returns a token valid for 5 minutes.
     */
    @PostMapping("/verify-password")
    public ResponseEntity<Map<String, String>> verifyPassword(
            @Valid @RequestBody VerifyPasswordRequest request, HttpServletRequest servletRequest) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        String token = authService.verifyCurrentPassword(authentication.getName(), request, servletRequest);
        return ResponseEntity.ok(Map.of("reauthToken", token));
    }

    /**
     * Changes the password for the currently logged-in user.
     *
     * @param request        The change password request.
     * @param servletRequest The HTTP request.
     * @return The response confirming the password change.
     */
    @PostMapping("/change-password")
    public ResponseEntity<MessageResponse> changePassword(
            @Valid @RequestBody ChangePasswordRequest request, HttpServletRequest servletRequest) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        UserDetails userDetails = (UserDetails) authentication.getPrincipal();
        return ResponseEntity.ok(authService.changePassword(userDetails.getUsername(), request, servletRequest));
    }

    /**
     * Logs out the current user by invalidating the specified refresh token.
     * This only closes the session for the current device.
     *
     * @param request        The logout request containing the refresh token to invalidate.
     * @param servletRequest The HTTP request.
     * @return The response confirming logout.
     */
    @PostMapping("/logout")
    public ResponseEntity<MessageResponse> logout(@Valid @RequestBody LogoutRequest request, HttpServletRequest servletRequest) {
        return ResponseEntity.ok(authService.logout(request, servletRequest));
    }

    /**
     * Retrieves the information of the currently logged-in user.
     *
     * @param full If true, returns the complete profile. If false, returns a summary.
     * @return The user's information.
     */
    @GetMapping("/me")
    public ResponseEntity<?> getLoggedInUserProfile(
            @RequestParam(name = "full", defaultValue = "false") boolean full) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()) {
            throw new IllegalStateException("User is not authenticated.");
        }
        UserDetails userDetails = (UserDetails) authentication.getPrincipal();

        if (full) {
            return ResponseEntity.ok(authService.getUserProfile(userDetails.getUsername()));
        }
        return ResponseEntity.ok(authService.getUserSummary(userDetails.getUsername()));
    }
}
