package com.penapay.auth.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "user_2fa")
public class UserTotpEntity {
    @Id @Column(name = "user_id") private UUID userId;
    @Column(name = "secret_ciphertext", nullable = false, columnDefinition = "text") private String secretCiphertext;
    @Column(nullable = false) private boolean confirmed;
    @Column(name = "last_accepted_step", nullable = false) private long lastAcceptedStep;
    @Column(name = "updated_at", nullable = false) private Instant updatedAt;

    protected UserTotpEntity() { }
    public UserTotpEntity(UUID userId, String secretCiphertext, boolean confirmed) {
        this.userId = userId; this.secretCiphertext = secretCiphertext; this.confirmed = confirmed;
        this.lastAcceptedStep = -1; this.updatedAt = Instant.now();
    }
    @PreUpdate void beforeUpdate() { updatedAt = Instant.now(); }
    public UUID getUserId() { return userId; }
    public String getSecretCiphertext() { return secretCiphertext; }
    public boolean isConfirmed() { return confirmed; }
    public long getLastAcceptedStep() { return lastAcceptedStep; }
    public void accept(long step) { lastAcceptedStep = step; }
    public void confirm() { confirmed = true; }
    public void setSecretCiphertext(String value) { secretCiphertext = value; }
}
