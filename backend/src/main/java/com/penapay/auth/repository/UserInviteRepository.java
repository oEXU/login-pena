package com.penapay.auth.repository;

import com.penapay.auth.domain.UserInviteEntity;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.data.jpa.repository.Modifying;

public interface UserInviteRepository extends JpaRepository<UserInviteEntity, UUID> {
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select i from UserInviteEntity i where i.tokenHash = :tokenHash")
    Optional<UserInviteEntity> findByTokenHashForUpdate(@Param("tokenHash") String tokenHash);
    @Modifying
    @Query("delete from UserInviteEntity i where i.userId = :userId")
    int deleteAllByUserId(@Param("userId") UUID userId);
}
