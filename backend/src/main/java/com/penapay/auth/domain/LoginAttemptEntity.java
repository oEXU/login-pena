package com.penapay.auth.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "login_attempts")
public class LoginAttemptEntity {
    @Id private UUID id;
    @Column(name = "user_id") private UUID userId;
    @Column(name = "email_hash", nullable = false, length = 64) private String emailHash;
    @Column(name = "ip_hash", nullable = false, length = 64) private String ipHash;
    @Column(nullable = false) private boolean succeeded;
    @Column(name = "created_at", nullable = false) private Instant createdAt;

    protected LoginAttemptEntity() { }
    public LoginAttemptEntity(UUID userId, String emailHash, String ipHash, boolean succeeded) {
        this.id = UUID.randomUUID(); this.userId = userId; this.emailHash = emailHash;
        this.ipHash = ipHash; this.succeeded = succeeded; this.createdAt = Instant.now();
    }
    public UUID getId() { return id; }
}
