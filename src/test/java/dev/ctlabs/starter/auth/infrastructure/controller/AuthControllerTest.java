package dev.ctlabs.starter.auth.infrastructure.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.ctlabs.starter.auth.application.dto.AuthResponse;
import dev.ctlabs.starter.auth.application.dto.ChangePasswordRequest;
import dev.ctlabs.starter.auth.application.dto.ForgotPasswordRequest;
import dev.ctlabs.starter.auth.application.dto.LoginRequest;
import dev.ctlabs.starter.auth.application.dto.LogoutRequest;
import dev.ctlabs.starter.auth.application.dto.RefreshTokenRequest;
import dev.ctlabs.starter.auth.application.dto.RegisterRequest;
import dev.ctlabs.starter.auth.application.dto.ResetPasswordRequest;
import dev.ctlabs.starter.auth.application.dto.VerifyPasswordRequest;
import dev.ctlabs.starter.auth.domain.model.User;
import dev.ctlabs.starter.auth.domain.repository.UserRepository;
import dev.ctlabs.starter.auth.domain.repository.VerificationCodeRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Transactional
@Testcontainers
class AuthControllerTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:latest");

    private final MockMvc mockMvc;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final ObjectMapper objectMapper;
    private final VerificationCodeRepository verificationCodeRepository;

    @Autowired
    public AuthControllerTest(
            MockMvc mockMvc,
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            ObjectMapper objectMapper,
            VerificationCodeRepository verificationCodeRepository) {
        this.mockMvc = mockMvc;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.objectMapper = objectMapper;
        this.verificationCodeRepository = verificationCodeRepository;
    }

    @BeforeEach
    void setUp() {
        userRepository.deleteAll();
    }

    // <editor-fold desc="Registration Tests">
    @Test
    void registerShouldReturnOkWhenValidEmailRequest() throws Exception {
        var request = new RegisterRequest("Juan", "Perez", "juan.perez@test.com", null, "Password123!");

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("User registered."));

        var user = userRepository.findByEmail("juan.perez@test.com").orElseThrow();

        assertThat(user.getProfile()).isNotNull();
        assertThat(user.getProfile().getFirstName()).isEqualTo("Juan");
        assertThat(user.getProfile().getLastName()).isEqualTo("Perez");

        assertThat(user.isEmailVerified()).isTrue();
        assertThat(user.getRoles()).extracting("name").contains("USER");
    }

    @Test
    void registerShouldReturnOkWhenValidPhoneRequest() throws Exception {
        var request = new RegisterRequest("Juan", "Perez", null, "+59170712345", "Password123!");

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("User registered."));

        var user = userRepository.findByPhoneNumber("+59170712345").orElseThrow();
        assertThat(user.isPhoneVerified()).isTrue();
    }

    @Test
    void registerShouldReturnOkWhenValidEmailAndPhoneRequest() throws Exception {
        var request = new RegisterRequest("Juan", "Perez", "juan.perez@test.com", "+59170712345", "Password123!");

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("User registered."));
    }

    @Test
    void registerShouldFailWhenEmailAlreadyExists() throws Exception {
        var user = new User();
        user.setEmail("existing@test.com");
        user.setPassword(passwordEncoder.encode("Password123!"));
        user.setStatus("active");
        userRepository.save(user);

        var request = new RegisterRequest("Juan", "Perez", "existing@test.com", null, "Password123!");

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void registerShouldFailWhenPhoneAlreadyExists() throws Exception {
        var user = new User();
        user.setPhoneNumber("+59170712345");
        user.setPassword(passwordEncoder.encode("Password123!"));
        user.setStatus("active");
        userRepository.save(user);

        var request = new RegisterRequest("Juan", "Perez", null, "+59170712345", "Password123!");

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void registerShouldFailWhenNoContactMethodProvided() throws Exception {
        var request = new RegisterRequest("Juan", "Perez", null, null, "Password123!");

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void registerShouldFailWhenPhoneFormatIsInvalid() throws Exception {
        var request = new RegisterRequest("Juan", "Perez", null, "12345", "Password123!");

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void registerShouldFailWhenFirstNameIsMissing() throws Exception {
        var request = new RegisterRequest(null, "Perez", "juan@test.com", null, "Password123!");

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void registerShouldFailWhenPasswordIsTooShort() throws Exception {
        var request = new RegisterRequest("Juan", "Perez", "juan.perez@test.com", null, "short");

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void registerShouldFailWhenEmailExistsWithDifferentCase() throws Exception {
        var user = new User();
        user.setEmail("mixedcase@test.com");
        user.setPassword(passwordEncoder.encode("Password123!"));
        user.setStatus("active");
        userRepository.save(user);

        var request = new RegisterRequest("Juan", "Perez", "MixedCase@Test.com", null, "Password123!");

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest());
    }
    // </editor-fold>

    // <editor-fold desc="Login Tests">
    @Test
    void loginShouldReturnOkWhenCredentialsAreValid() throws Exception {
        var registerRequest = new RegisterRequest("Login", "Success", "loginsuccess@test.com", null, "Password123!");
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(registerRequest)))
                .andExpect(status().isOk());

        var loginRequest = new LoginRequest("loginsuccess@test.com", "Password123!");

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").exists())
                .andExpect(jsonPath("$.refreshToken").exists());
    }

    @Test
    void loginShouldFailWhenEmailInvalid() throws Exception {
        var request = new LoginRequest("unknown@test.com", "Password123!");

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void loginShouldFailWhenPhoneInvalid() throws Exception {
        var request = new LoginRequest("+59100000000", "Password123!");

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void loginShouldFailWhenEmailValidButPasswordIncorrect() throws Exception {
        var registerRequest = new RegisterRequest("Login", "User", "login@test.com", null, "Password123!");

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(registerRequest)))
                .andExpect(status().isOk());

        var loginRequest = new LoginRequest("login@test.com", "WrongPassword!");

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void loginShouldFailWhenPhoneValidButPasswordIncorrect() throws Exception {
        var registerRequest = new RegisterRequest("Login", "User", null, "+59170712345", "Password123!");

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(registerRequest)))
                .andExpect(status().isOk());

        var loginRequest = new LoginRequest("+59170712345", "WrongPassword!");

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void loginShouldFailWhenUserIsSuspended() throws Exception {
        var registerRequest = new RegisterRequest("Suspended", "User", "suspended@test.com", null, "Password123!");
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(registerRequest)))
                .andExpect(status().isOk());

        var user = userRepository.findByEmail("suspended@test.com").orElseThrow();
        user.setStatus("suspended");
        userRepository.save(user);

        var loginRequest = new LoginRequest("suspended@test.com", "Password123!");
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void loginShouldFailWhenUserIsArchived() throws Exception {
        var registerRequest = new RegisterRequest("Archived", "User", "archived@test.com", null, "Password123!");
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(registerRequest)));

        var user = userRepository.findByEmail("archived@test.com").orElseThrow();
        user.setStatus("archived");
        userRepository.save(user);

        var loginRequest = new LoginRequest("archived@test.com", "Password123!");
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void loginShouldSucceedWithDifferentCaseEmail() throws Exception {
        var user = new User();
        user.setEmail("casesensitive@test.com");
        user.setPassword(passwordEncoder.encode("Password123!"));
        user.setStatus("active");
        user.setEmailVerified(true);
        userRepository.save(user);

        var loginRequest = new LoginRequest("CaseSensitive@Test.com", "Password123!");

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andExpect(status().isOk());
    }
    // </editor-fold>

    // <editor-fold desc="Refresh Token Tests">
    @Test
    void refreshTokenShouldReturnNewAccessToken() throws Exception {
        var registerRequest = new RegisterRequest("Refresh", "Token", "refresh@test.com", null, "Password123!");
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(registerRequest)));

        var loginRequest = new LoginRequest("refresh@test.com", "Password123!");
        String responseJson = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andReturn()
                .getResponse()
                .getContentAsString();

        var authResponse = objectMapper.readValue(responseJson, AuthResponse.class);
        var refreshRequest = new RefreshTokenRequest(authResponse.refreshToken());

        mockMvc.perform(post("/api/auth/refresh-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(refreshRequest)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").exists());
    }

    @Test
    void refreshTokenShouldFailWhenTokenFormatIsInvalid() throws Exception {
        var refreshRequest = new RefreshTokenRequest("invalid-format");

        mockMvc.perform(post("/api/auth/refresh-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(refreshRequest)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void refreshTokenShouldFailWhenTokenDoesNotExist() throws Exception {
        var randomId = java.util.UUID.randomUUID();
        var refreshRequest = new RefreshTokenRequest(randomId + ":some-secret");

        mockMvc.perform(post("/api/auth/refresh-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(refreshRequest)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void refreshTokenShouldFailWhenTokenHashDoesNotMatch() throws Exception {
        var registerRequest = new RegisterRequest("Hash", "Test", "hash@test.com", null, "Password123!");
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(registerRequest)));

        var loginRequest = new LoginRequest("hash@test.com", "Password123!");
        String responseJson = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andReturn()
                .getResponse()
                .getContentAsString();

        var authResponse = objectMapper.readValue(responseJson, AuthResponse.class);
        String validToken = authResponse.refreshToken();
        String[] parts = validToken.split(":");
        String tamperedToken = parts[0] + ":tampered-secret";

        var refreshRequest = new RefreshTokenRequest(tamperedToken);

        mockMvc.perform(post("/api/auth/refresh-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(refreshRequest)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void refreshTokenShouldFailWhenUserIsSuspended() throws Exception {
        var registerRequest =
                new RegisterRequest("Suspend", "Refresh", "suspend_refresh@test.com", null, "Password123!");
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(registerRequest)));

        var loginRequest = new LoginRequest("suspend_refresh@test.com", "Password123!");
        String responseJson = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andReturn()
                .getResponse()
                .getContentAsString();

        var authResponse = objectMapper.readValue(responseJson, AuthResponse.class);

        var user = userRepository.findByEmail("suspend_refresh@test.com").orElseThrow();
        user.setStatus("suspended");
        userRepository.save(user);

        var refreshRequest = new RefreshTokenRequest(authResponse.refreshToken());

        mockMvc.perform(post("/api/auth/refresh-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(refreshRequest)))
                .andExpect(status().isBadRequest());
    }
    // </editor-fold>

    // <editor-fold desc="Logout Tests">
    @Test
    void logoutShouldReturnOkWhenAuthenticated() throws Exception {
        var registerRequest = new RegisterRequest("Logout", "User", "logout@test.com", null, "Password123!");
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(registerRequest)));

        var loginRequest = new LoginRequest("logout@test.com", "Password123!");
        String responseJson = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andReturn().getResponse().getContentAsString();

        var authResponse = objectMapper.readValue(responseJson, AuthResponse.class);
        var logoutRequest = new LogoutRequest(authResponse.refreshToken());

        mockMvc.perform(post("/api/auth/logout")
                        .header("Authorization", "Bearer " + authResponse.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(logoutRequest)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Logout successful."));

        var refreshRequest = new RefreshTokenRequest(authResponse.refreshToken());
        mockMvc.perform(post("/api/auth/refresh-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(refreshRequest)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void logoutShouldReturnUnauthorizedWhenNotAuthenticated() throws Exception {
        var logoutRequest = new LogoutRequest("some-id:some-token");

        mockMvc.perform(post("/api/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(logoutRequest)))
                .andExpect(status().isUnauthorized());
    }
    // </editor-fold>

    // <editor-fold desc="Me Endpoint Tests">
    @Test
    void getMeShouldReturnSummaryWhenAuthenticated() throws Exception {
        var registerRequest = new RegisterRequest("Me", "Summary", "me.summary@test.com", null, "Password123!");
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(registerRequest)));

        var loginRequest = new LoginRequest("me.summary@test.com", "Password123!");
        String responseJson = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andReturn().getResponse().getContentAsString();

        var authResponse = objectMapper.readValue(responseJson, AuthResponse.class);

        mockMvc.perform(get("/api/auth/me")
                        .header("Authorization", "Bearer " + authResponse.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("me.summary@test.com"))
                .andExpect(jsonPath("$.firstName").value("Me"))
                .andExpect(jsonPath("$.roles").doesNotExist());
    }

    @Test
    void getMeShouldReturnFullProfileWhenRequested() throws Exception {
        var registerRequest = new RegisterRequest("Me", "Full", "me.full@test.com", null, "Password123!");
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(registerRequest)));

        var loginRequest = new LoginRequest("me.full@test.com", "Password123!");
        String responseJson = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andReturn().getResponse().getContentAsString();

        var authResponse = objectMapper.readValue(responseJson, AuthResponse.class);

        mockMvc.perform(get("/api/auth/me")
                        .param("full", "true")
                        .header("Authorization", "Bearer " + authResponse.accessToken()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("me.full@test.com"))
                .andExpect(jsonPath("$.roles").isArray())
                .andExpect(jsonPath("$.roles[0]").value("USER"))
                .andExpect(jsonPath("$.metadata").isMap())
                .andExpect(jsonPath("$.createdAt").exists());
    }

    @Test
    void getMeShouldReturnUnauthorizedWhenNoToken() throws Exception {
        mockMvc.perform(get("/api/auth/me"))
                .andExpect(status().isUnauthorized());
    }
    // </editor-fold>

    // <editor-fold desc="Password Change Tests">
    @Test
    void changePasswordShouldSucceedWithCurrentPassword() throws Exception {
        String email = "change.direct@test.com";
        String oldPwd = "OldPassword123!";
        String newPwd = "NewPassword123!";

        var reg = new RegisterRequest("User", "Direct", email, null, oldPwd);
        mockMvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON).content(objectMapper.writeValueAsString(reg)));

        var login = new LoginRequest(email, oldPwd);
        String loginRes = mockMvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON).content(objectMapper.writeValueAsString(login)))
                .andReturn().getResponse().getContentAsString();
        var tokens = objectMapper.readValue(loginRes, AuthResponse.class);

        var changeReq = new ChangePasswordRequest(oldPwd, newPwd, null);
        mockMvc.perform(post("/api/auth/change-password")
                        .header("Authorization", "Bearer " + tokens.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(changeReq)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Password updated successfully."));

        mockMvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON).content(objectMapper.writeValueAsString(new LoginRequest(email, newPwd))))
                .andExpect(status().isOk());
    }

    @Test
    void changePasswordShouldSucceedWithReauthToken() throws Exception {
        String email = "change.step@test.com";
        String oldPwd = "OldPassword123!";
        String newPwd = "NewPassword123!";

        var reg = new RegisterRequest("User", "Step", email, null, oldPwd);
        mockMvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON).content(objectMapper.writeValueAsString(reg)));

        var login = new LoginRequest(email, oldPwd);
        String loginRes = mockMvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON).content(objectMapper.writeValueAsString(login)))
                .andReturn().getResponse().getContentAsString();
        var tokens = objectMapper.readValue(loginRes, AuthResponse.class);

        var verifyRes = mockMvc.perform(post("/api/auth/verify-password")
                        .header("Authorization", "Bearer " + tokens.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new VerifyPasswordRequest(oldPwd))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String reauthToken = objectMapper.readTree(verifyRes).get("reauthToken").asText();

        var changeReq = new ChangePasswordRequest(null, newPwd, reauthToken);
        mockMvc.perform(post("/api/auth/change-password")
                        .header("Authorization", "Bearer " + tokens.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(changeReq)))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON).content(objectMapper.writeValueAsString(new LoginRequest(email, newPwd))))
                .andExpect(status().isOk());
    }

    @Test
    void changePasswordShouldFailWithWrongCurrentPassword() throws Exception {
        String email = "change.pwd.wrong@test.com";
        String oldPwd = "OldPassword123!";

        var reg = new RegisterRequest("User", "Wrong", email, null, oldPwd);
        mockMvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON).content(objectMapper.writeValueAsString(reg)));

        var login = new LoginRequest(email, oldPwd);
        String loginRes = mockMvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON).content(objectMapper.writeValueAsString(login)))
                .andReturn().getResponse().getContentAsString();
        var tokens = objectMapper.readValue(loginRes, AuthResponse.class);

        var changeReq = new ChangePasswordRequest("Incorrect", "NewPwd123!", null);
        mockMvc.perform(post("/api/auth/change-password")
                        .header("Authorization", "Bearer " + tokens.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(changeReq)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void changePasswordShouldReturnUnauthorizedWhenNoToken() throws Exception {
        var changeReq = new ChangePasswordRequest("old", "new", null);
        mockMvc.perform(post("/api/auth/change-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(changeReq)))
                .andExpect(status().isUnauthorized());
    }
    // </editor-fold>

    // <editor-fold desc="Password Management Tests">
    @Test
    void forgotPasswordShouldGenerateCode() throws Exception {
        var registerRequest = new RegisterRequest("Forgot", "Test", "forgot@test.com", null, "Password123!");
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(registerRequest)));

        var forgotRequest = new ForgotPasswordRequest("forgot@test.com");
        mockMvc.perform(post("/api/auth/forgot-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(forgotRequest)))
                .andExpect(status().isOk());

        var user = userRepository.findByEmail("forgot@test.com").orElseThrow();
        boolean hasCode = verificationCodeRepository.findAll().stream()
                .anyMatch(vc -> vc.getUser().getId().equals(user.getId()) && "PASSWORD_RESET".equals(vc.getType()));
        assertThat(hasCode).isTrue();
    }

    @Test
    void resetPasswordShouldUpdatePassword() throws Exception {
        var registerRequest = new RegisterRequest("Reset", "Test", "reset@test.com", null, "Password123!");
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(registerRequest)));

        var forgotRequest = new ForgotPasswordRequest("reset@test.com");
        mockMvc.perform(post("/api/auth/forgot-password")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(forgotRequest)));

        var user = userRepository.findByEmail("reset@test.com").orElseThrow();
        var codeEntity = verificationCodeRepository.findAll().stream()
                .filter(vc -> vc.getUser().getId().equals(user.getId()) && "PASSWORD_RESET".equals(vc.getType()))
                .findFirst()
                .orElseThrow();

        var resetRequest = new ResetPasswordRequest("reset@test.com", codeEntity.getCode(), "NewPassword456!");
        mockMvc.perform(post("/api/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(resetRequest)))
                .andExpect(status().isOk());

        var loginRequest = new LoginRequest("reset@test.com", "NewPassword456!");
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andExpect(status().isOk());

        var oldLoginRequest = new LoginRequest("reset@test.com", "Password123!");
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(oldLoginRequest)))
                .andExpect(status().isUnauthorized());
    }
    // </editor-fold>

    // <editor-fold desc="Resend Verification Tests">
    @Test
    void resendVerificationShouldFailWhenUserNotFound() throws Exception {
        var request = """
                {
                  "username": "nonexistent@test.com",
                  "channel": "email"
                }
                """;

        mockMvc.perform(post("/api/auth/resend-verification")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isBadRequest());
    }

    @Test
    void resendVerificationShouldFailWhenAlreadyVerified() throws Exception {
        var registerRequest = new RegisterRequest("Test", "User", "verified@test.com", null, "Password123!");
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(registerRequest)));

        // User is auto-verified in test mode (provider = NONE)
        var request = """
                {
                  "username": "verified@test.com",
                  "channel": "email"
                }
                """;

        mockMvc.perform(post("/api/auth/resend-verification")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isBadRequest());
    }

    @Test
    void resendVerificationShouldFailWhenInvalidChannel() throws Exception {
        var request = """
                {
                  "username": "test@test.com",
                  "channel": "invalid"
                }
                """;

        mockMvc.perform(post("/api/auth/resend-verification")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(request))
                .andExpect(status().isBadRequest());
    }
    // </editor-fold>
}
