package com.penapay.auth.repository;

import com.penapay.auth.domain.UserTotpEntity;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface UserTotpRepository extends JpaRepository<UserTotpEntity, UUID> {
    Optional<UserTotpEntity> findByUserId(UUID userId);
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select t from UserTotpEntity t where t.userId = :userId")
    Optional<UserTotpEntity> findByUserIdForUpdate(@Param("userId") UUID userId);
}
