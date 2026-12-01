package com.penapay.auth.repository;

import com.penapay.auth.domain.RecoveryCodeEntity;
import jakarta.persistence.LockModeType;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface RecoveryCodeRepository extends JpaRepository<RecoveryCodeEntity, UUID> {
    List<RecoveryCodeEntity> findAllByUserIdAndUsedAtIsNull(UUID userId);
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from RecoveryCodeEntity c where c.userId = :userId and c.codeHash = :codeHash and c.usedAt is null")
    Optional<RecoveryCodeEntity> findUnusedForUpdate(@Param("userId") UUID userId, @Param("codeHash") String codeHash);
    long deleteAllByUserId(UUID userId);
}
