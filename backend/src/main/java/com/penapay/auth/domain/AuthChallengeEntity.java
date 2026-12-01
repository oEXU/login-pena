package com.penapay.auth.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "auth_challenges")
public class AuthChallengeEntity {
    @Id private UUID id;
    @Column(name = "user_id") private UUID userId;
    @Column(name = "email_hash", nullable = false, length = 64) private String emailHash;
    @Column(name = "expires_at", nullable = false) private Instant expiresAt;
    @Column(nullable = false) private short attempts;
    @Column(name = "consumed_at") private Instant consumedAt;
    @Column(name = "created_at", nullable = false) private Instant createdAt;

    protected AuthChallengeEntity() { }
    public AuthChallengeEntity(UUID userId, String emailHash, Instant expiresAt) {
        this.id = UUID.randomUUID(); this.userId = userId; this.emailHash = emailHash;
        this.expiresAt = expiresAt; this.attempts = 0; this.createdAt = Instant.now();
    }
    public UUID getId() { return id; }
    public UUID getUserId() { return userId; }
    public String getEmailHash() { return emailHash; }
    public Instant getExpiresAt() { return expiresAt; }
    public short getAttempts() { return attempts; }
    public Instant getConsumedAt() { return consumedAt; }
    public boolean isUsableAt(Instant now) { return userId != null && attempts < 5 && consumedAt == null && expiresAt.isAfter(now); }
    public void incrementAttempts() { if (attempts < 5) attempts++; }
    public void consume() { consumedAt = Instant.now(); }
}
