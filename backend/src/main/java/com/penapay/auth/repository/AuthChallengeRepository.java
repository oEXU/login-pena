package com.penapay.auth.repository;

import com.penapay.auth.domain.AuthChallengeEntity;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface AuthChallengeRepository extends JpaRepository<AuthChallengeEntity, UUID> {
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from AuthChallengeEntity c where c.id = :id")
    Optional<AuthChallengeEntity> findByIdForUpdate(@Param("id") UUID id);
}
