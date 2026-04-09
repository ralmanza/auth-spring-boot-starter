package dev.ctlabs.starter.auth.infrastructure.security;

import dev.ctlabs.starter.auth.domain.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Transactional
@Testcontainers
@TestPropertySource(properties = {
        "ctlabs.auth.api-key-auth.enabled=true",
        "ctlabs.auth.api-key-auth.header-name=X-TEST-API-KEY",
        "ctlabs.auth.api-key-auth.authorized-keys=secret-mobile-key-123,another-key-456"
})
class ApiKeyAuthenticationTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:latest");

    private final MockMvc mockMvc;
    private final UserRepository userRepository;

    @Autowired
    public ApiKeyAuthenticationTest(MockMvc mockMvc, UserRepository userRepository) {
        this.mockMvc = mockMvc;
        this.userRepository = userRepository;
    }

    @BeforeEach
    void setUp() {
        userRepository.deleteAll();
    }

    @Test
    void shouldAllowAccessWhenValidApiKeyIsProvided() throws Exception {
        mockMvc.perform(get("/api/auth/me")
                        .header("X-TEST-API-KEY", "secret-mobile-key-123")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest());
    }

    @Test
    void shouldDenyAccessWhenInvalidApiKeyIsProvided() throws Exception {
        mockMvc.perform(get("/api/auth/me")
                        .header("X-TEST-API-KEY", "wrong-key")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldDenyAccessWhenApiKeyIsMissing() throws Exception {
        mockMvc.perform(get("/api/auth/me")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldAllowAccessWithAlternativeAuthorizedKey() throws Exception {
        mockMvc.perform(get("/api/auth/me")
                        .header("X-TEST-API-KEY", "another-key-456")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest());
    }

    @Test
    void shouldIgnoreApiKeyInWrongHeader() throws Exception {
        mockMvc.perform(get("/api/auth/me")
                        .header("X-WRONG-HEADER", "secret-mobile-key-123")
                        .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }
}