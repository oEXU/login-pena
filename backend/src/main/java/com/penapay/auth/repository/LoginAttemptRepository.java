package com.penapay.auth.repository;

import com.penapay.auth.domain.LoginAttemptEntity;
import java.time.Instant;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface LoginAttemptRepository extends JpaRepository<LoginAttemptEntity, UUID> {
    long countByUserIdAndSucceededFalseAndCreatedAtAfter(UUID userId, Instant since);
}
