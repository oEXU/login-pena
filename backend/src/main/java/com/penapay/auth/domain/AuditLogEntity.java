package com.penapay.auth.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "audit_logs")
public class AuditLogEntity {
    @Id private UUID id;
    @Column(name = "user_id") private UUID userId;
    @Column(name = "event_type", nullable = false, length = 48) private String eventType;
    @Column(nullable = false, length = 24) private String outcome;
    @Column(name = "ip_hash", length = 64) private String ipHash;
    @Column(name = "created_at", nullable = false) private Instant createdAt;

    protected AuditLogEntity() { }
    public AuditLogEntity(UUID userId, String eventType, String outcome, String ipHash) {
        this.id = UUID.randomUUID(); this.userId = userId; this.eventType = eventType;
        this.outcome = outcome; this.ipHash = ipHash; this.createdAt = Instant.now();
    }
}
