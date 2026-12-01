package com.penapay.auth.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "user_invites")
public class UserInviteEntity {
    @Id private UUID id;
    @Column(name = "user_id", nullable = false) private UUID userId;
    @Column(name = "token_hash", nullable = false, unique = true, length = 64) private String tokenHash;
    @Column(name = "expires_at", nullable = false) private Instant expiresAt;
    @Column(nullable = false) private short attempts;
    @Column(name = "used_at") private Instant usedAt;
    @Column(name = "created_at", nullable = false) private Instant createdAt;

    protected UserInviteEntity() { }
    public UserInviteEntity(UUID userId, String tokenHash, Instant expiresAt) {
        this.id = UUID.randomUUID(); this.userId = userId; this.tokenHash = tokenHash;
        this.expiresAt = expiresAt; this.attempts = 0; this.createdAt = Instant.now();
    }
    public UUID getId() { return id; }
    public UUID getUserId() { return userId; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getUsedAt() { return usedAt; }
    public boolean isUsableAt(Instant now) { return usedAt == null && attempts < 5 && expiresAt.isAfter(now); }
    public void incrementAttempts() { if (attempts < 5) attempts++; }
    public void use() { usedAt = Instant.now(); }
}
