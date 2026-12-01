package com.penapay.auth.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "recovery_codes")
public class RecoveryCodeEntity {
    @Id private UUID id;
    @Column(name = "user_id", nullable = false) private UUID userId;
    @Column(name = "code_hash", nullable = false, unique = true, length = 64) private String codeHash;
    @Column(name = "used_at") private Instant usedAt;
    @Column(name = "created_at", nullable = false) private Instant createdAt;

    protected RecoveryCodeEntity() { }
    public RecoveryCodeEntity(UUID userId, String codeHash) {
        this.id = UUID.randomUUID(); this.userId = userId; this.codeHash = codeHash; this.createdAt = Instant.now();
    }
    public UUID getId() { return id; }
    public UUID getUserId() { return userId; }
    public String getCodeHash() { return codeHash; }
    public boolean isUnused() { return usedAt == null; }
    public void use() { usedAt = Instant.now(); }
}
