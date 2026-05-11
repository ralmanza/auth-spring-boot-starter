package dev.ctlabs.starter.auth.autoconfigure;

import dev.ctlabs.starter.auth.application.service.AuthService;
import dev.ctlabs.starter.auth.application.service.SocialProviderService;
import dev.ctlabs.starter.auth.application.service.UserManagementService;
import dev.ctlabs.starter.auth.infrastructure.config.AuthFlywayConfig;
import dev.ctlabs.starter.auth.infrastructure.config.AuthJpaConfig;
import dev.ctlabs.starter.auth.infrastructure.config.MailConfig;
import dev.ctlabs.starter.auth.infrastructure.config.PhoneConfig;
import dev.ctlabs.starter.auth.infrastructure.config.SecurityConfig;
import dev.ctlabs.starter.auth.infrastructure.controller.AuthController;
import dev.ctlabs.starter.auth.infrastructure.security.CustomUserDetailsService;
import dev.ctlabs.starter.auth.infrastructure.security.JwtAuthenticationFilter;
import dev.ctlabs.starter.auth.infrastructure.security.JwtService;
import dev.ctlabs.starter.auth.infrastructure.service.EmailService;
import dev.ctlabs.starter.auth.infrastructure.service.PhoneService;
import dev.ctlabs.starter.auth.infrastructure.service.social.NoOpSocialProviderService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.flywaydb.core.Flyway;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurationPackage;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Auto-configuration for the Auth Starter.
 * Configures JPA, security, and initial administrative user.
 */
@Slf4j
@Configuration
@RequiredArgsConstructor
@AutoConfiguration(
        after = {DataSourceAutoConfiguration.class, HibernateJpaAutoConfiguration.class},
        before = {SecurityAutoConfiguration.class, UserDetailsServiceAutoConfiguration.class}
)
@EnableConfigurationProperties(AuthProperties.class)
@AutoConfigurationPackage(basePackages = "dev.ctlabs.starter.auth")
@Import({
        SecurityConfig.class,
        MailConfig.class,
        PhoneConfig.class,
        AuthFlywayConfig.class,
        AuthJpaConfig.class,
        AuthService.class,
        UserManagementService.class,
        AuthController.class,
        JwtAuthenticationFilter.class,
        JwtService.class,
        CustomUserDetailsService.class,
        EmailService.class,
        PhoneService.class
})
@ConditionalOnClass(Flyway.class)
@ConditionalOnProperty(
        prefix = "ctlabs.auth.db",
        name = "migration-enabled",
        havingValue = "true",
        matchIfMissing = true)
public class AuthAutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(AuthAutoConfiguration.class);

    /**
     * Bean that provides a password encoder.
     *
     * @return A BCryptPasswordEncoder instance.
     */
    @Bean
    @ConditionalOnMissingBean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    /**
     * Provides a default No-Op implementation of SocialProviderService if the client
     * application hasn't provided one.
     *
     * @return A NoOpSocialProviderService instance.
     */
    @Bean
    @ConditionalOnMissingBean(SocialProviderService.class)
    public SocialProviderService socialProviderService() {
        return new NoOpSocialProviderService();
    }

    /**
     * Creates an initial admin user if configured.
     *
     * @param userManagementService The service to manage users.
     * @param authProperties        The authentication properties.
     * @return A CommandLineRunner that creates the admin user.
     */
    @Bean
    @ConditionalOnProperty(prefix = "ctlabs.auth.admin", name = "enabled", havingValue = "true")
    public CommandLineRunner createInitialAdmin(
            UserManagementService userManagementService, AuthProperties authProperties) {
        return args -> {
            AuthProperties.Admin adminProps = authProperties.getAdmin();
            if (adminProps.getEmail() == null || adminProps.getPassword() == null) {
                log.warn("Admin user creation enabled but email or password not provided in properties.");
                return;
            }
            userManagementService.createAdminUserIfNotExists(adminProps);
        };
    }
}
