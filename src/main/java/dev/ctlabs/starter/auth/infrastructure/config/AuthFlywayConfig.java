package dev.ctlabs.starter.auth.infrastructure.config;

import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.flywaydb.core.Flyway;
import org.springframework.boot.autoconfigure.AutoConfigureBefore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.flyway.autoconfigure.FlywayAutoConfiguration;
import org.springframework.boot.flyway.autoconfigure.FlywayConfigurationCustomizer;
import org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import javax.sql.DataSource;

/**
 * Configuration for Flyway database migrations for the Auth starter.
 * Ensures starter migrations are applied before the main project's migrations and JPA.
 */
@Slf4j
@Configuration
@RequiredArgsConstructor
@ConditionalOnClass(Flyway.class)
@ConditionalOnProperty(
        prefix = "ctlabs.auth.db",
        name = "migration-enabled",
        havingValue = "true",
        matchIfMissing = true)
@AutoConfigureBefore({FlywayAutoConfiguration.class, HibernateJpaAutoConfiguration.class})
public class AuthFlywayConfig {

    private final DataSource dataSource;

    /**
     * Step 1: Manual migration for the starter.
     * Running this in @PostConstruct ensures that the tables exist before the main app's Flyway
     * even starts to scan the database.
     */
    @PostConstruct
    public void migrateStarterSchema() {
        log.info(">>> AUTH STARTER: APPLYING SCHEMA MIGRATIONS (Independent Table) <<<");
        try {
            Flyway.configure()
                    .dataSource(dataSource)
                    .locations("classpath:ctlabs/auth/migration")
                    .table("ctlabs_auth_schema_history")
                    .baselineOnMigrate(true)
                    .baselineVersion("0")
                    .load()
                    .migrate();
            log.info(">>> AUTH STARTER: SCHEMA MIGRATIONS APPLIED <<<");
        } catch (Exception e) {
            log.error(">>> AUTH STARTER: CRITICAL ERROR IN MIGRATIONS <<<", e);
            throw e;
        }
    }

    /**
     * Step 2: Integration with the main project's Flyway.
     * We DON'T add our locations here to avoid version collision (e.g., both having V1).
     * We only enable 'baselineOnMigrate' to prevent the main Flyway from failing
     * when it sees the tables created in Step 1.
     */
    @Bean
    public FlywayConfigurationCustomizer authFlywayConfigurationCustomizer() {
        return configuration -> {
            log.info(">>> INTEGRATING WITH MAIN FLYWAY: ENABLING BASELINE FOR COMPATIBILITY <<<");
            configuration.baselineOnMigrate(true);
            configuration.baselineVersion("0");
        };
    }
}
