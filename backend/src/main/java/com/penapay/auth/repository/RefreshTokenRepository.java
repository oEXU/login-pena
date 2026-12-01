package com.penapay.auth.repository;

import com.penapay.auth.domain.RefreshTokenEntity;
import jakarta.persistence.LockModeType;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.time.Instant;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface RefreshTokenRepository extends JpaRepository<RefreshTokenEntity, UUID> {
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select r from RefreshTokenEntity r where r.tokenHash = :tokenHash")
    Optional<RefreshTokenEntity> findByTokenHashForUpdate(@Param("tokenHash") String tokenHash);
    @Modifying
    @Query("update RefreshTokenEntity r set r.revokedAt = current_timestamp where r.familyId = :familyId and r.revokedAt is null")
    int revokeFamily(@Param("familyId") UUID familyId);
    @Modifying
    @Query("update RefreshTokenEntity r set r.revokedAt = current_timestamp where r.userId = :userId and r.revokedAt is null")
    int revokeUser(@Param("userId") UUID userId);
    List<RefreshTokenEntity> findAllByUserIdAndRevokedAtIsNull(UUID userId);
    boolean existsByFamilyIdAndUserIdAndRevokedAtIsNullAndExpiresAtAfter(UUID familyId, UUID userId, Instant now);
}
