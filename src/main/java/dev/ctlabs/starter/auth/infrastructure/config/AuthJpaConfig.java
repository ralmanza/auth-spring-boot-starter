package dev.ctlabs.starter.auth.infrastructure.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.data.jpa.repository.config.EnableJpaAuditing;

/**
 * Enables JPA Auditing (createdAt, updatedAt) for the starter.
 */
@Configuration
@EnableJpaAuditing
public class AuthJpaConfig {
}