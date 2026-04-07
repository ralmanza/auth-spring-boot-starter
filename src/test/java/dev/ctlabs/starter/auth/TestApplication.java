package dev.ctlabs.starter.auth;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

/**
 * Test application to provide a Spring context for integration tests.
 * This class is located in src/test so it won't be included in the starter JAR.
 */
@SpringBootApplication
@EntityScan(basePackages = "dev.ctlabs.starter.auth.domain.model")
@EnableJpaRepositories(basePackages = "dev.ctlabs.starter.auth.domain.repository")
public class TestApplication {
}