package dev.ctlabs.starter.auth.domain.model;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import java.time.Instant;
import java.util.UUID;

/**
 * Entity representing an audit log entry.
 * Captures systematic events for security and debugging purposes.
 */
@Entity
@Table(name = "auth_audit_logs")
@Getter
@Setter
@EntityListeners(AuditingEntityListener.class)
public class AuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private UUID userId;

    private String eventType;

    private String ipAddress;

    private String userAgent;

    @CreatedDate
    @Column(updatable = false, nullable = false)
    private Instant createdAt;
}