package com.penapay.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.penapay.auth.config.AuthCryptoService;
import com.penapay.auth.domain.AuthChallengeEntity;
import com.penapay.auth.domain.UserEntity;
import com.penapay.auth.domain.UserTotpEntity;
import com.penapay.auth.repository.AuthChallengeRepository;
import com.penapay.auth.repository.LoginAttemptRepository;
import com.penapay.auth.repository.UserRepository;
import com.penapay.auth.repository.UserTotpRepository;
import com.penapay.auth.web.ApiException;
import java.time.Instant;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {
    @Mock UserRepository users;
    @Mock UserTotpRepository totpRepository;
    @Mock AuthChallengeRepository challenges;
    @Mock LoginAttemptRepository attempts;
    @Mock AuthCryptoService crypto;
    @Mock TotpService totp;
    @Mock RecoveryCodeService recoveryCodes;
    @Mock RateLimitService rateLimits;
    @Mock AuditService audit;
    @Mock NotificationService notifications;
    @InjectMocks AuthService service;

    @Test
    void unknownEmailGetsSameGenericChallengeShape() {
        when(crypto.keyedHash(anyString())).thenReturn("h".repeat(64));
        when(users.findByEmailIgnoreCase("person@example.com")).thenReturn(Optional.empty());
        when(totpRepository.findByUserId(new UUID(0, 0))).thenReturn(Optional.empty());
        when(challenges.save(any(AuthChallengeEntity.class))).thenAnswer(invocation -> invocation.getArgument(0));

        AuthService.IdentifyResult result = service.identify(" Person@Example.com ", "127.0.0.1");

        assertThat(result.challengeId()).isNotNull();
        assertThat(result.expiresInSeconds()).isEqualTo(300);
        assertThat(result.message()).isEqualTo("Informe o código do seu aplicativo autenticador");
        ArgumentCaptor<AuthChallengeEntity> challenge = ArgumentCaptor.forClass(AuthChallengeEntity.class);
        verify(challenges).save(challenge.capture());
        assertThat(challenge.getValue().getUserId()).isNull();
        verify(rateLimits).identify("127.0.0.1", "person@example.com");
    }

    @Test
    void activeTotpAccountGetsTheSameGenericChallengeShape() {
        when(crypto.keyedHash(anyString())).thenReturn("e".repeat(64));
        UserEntity user = new UserEntity("person@example.com", "USER");
        when(users.findByEmailIgnoreCase("person@example.com")).thenReturn(Optional.of(user));
        when(totpRepository.findByUserId(user.getId())).thenReturn(Optional.of(new UserTotpEntity(user.getId(), "cipher", true)));
        when(challenges.save(any(AuthChallengeEntity.class))).thenAnswer(invocation -> invocation.getArgument(0));

        AuthService.IdentifyResult result = service.identify("person@example.com", "127.0.0.1");

        assertThat(result.expiresInSeconds()).isEqualTo(300);
        assertThat(result.message()).isEqualTo("Informe o código do seu aplicativo autenticador");
        ArgumentCaptor<AuthChallengeEntity> challenge = ArgumentCaptor.forClass(AuthChallengeEntity.class);
        verify(challenges).save(challenge.capture());
        assertThat(challenge.getValue().getUserId()).isEqualTo(user.getId());
    }

    @Test
    void expiredChallengeIsRejectedBeforeLookingUpTheUser() {
        UUID userId = UUID.randomUUID();
        AuthChallengeEntity challenge = new AuthChallengeEntity(userId, "h".repeat(64), Instant.now().minusSeconds(1));
        when(challenges.findByIdForUpdate(challenge.getId())).thenReturn(Optional.of(challenge));

        assertThatThrownBy(() -> service.verify(challenge.getId(), "123456", "127.0.0.1"))
                .isInstanceOf(ApiException.class);

        verify(rateLimits).verify("127.0.0.1", challenge.getEmailHash(), userId.toString());
        verify(totp).performDummyCheck();
    }

    @Test
    void challengeStopsAcceptingCodesAfterFiveAttempts() {
        UUID userId = UUID.randomUUID();
        AuthChallengeEntity challenge = new AuthChallengeEntity(userId, "h".repeat(64), Instant.now().plusSeconds(300));
        for (int attempt = 0; attempt < 5; attempt++) challenge.incrementAttempts();
        when(challenges.findByIdForUpdate(challenge.getId())).thenReturn(Optional.of(challenge));

        assertThatThrownBy(() -> service.verify(challenge.getId(), "123456", "127.0.0.1"))
                .isInstanceOf(ApiException.class);

        assertThat(challenge.getAttempts()).isEqualTo((short) 5);
        verify(totp).performDummyCheck();
    }

    @Test
    void userWithoutConfirmedTotpCannotAuthenticate() {
        UserEntity user = new UserEntity("person@example.com", "USER");
        AuthChallengeEntity challenge = new AuthChallengeEntity(user.getId(), "h".repeat(64), Instant.now().plusSeconds(300));
        when(challenges.findByIdForUpdate(challenge.getId())).thenReturn(Optional.of(challenge));
        when(users.findById(user.getId())).thenReturn(Optional.of(user));
        when(totpRepository.findByUserIdForUpdate(user.getId()))
                .thenReturn(Optional.of(new UserTotpEntity(user.getId(), "cipher", false)));
        when(attempts.countByUserIdAndSucceededFalseAndCreatedAtAfter(any(), any())).thenReturn(1L);
        when(crypto.keyedHash("ip:127.0.0.1")).thenReturn("i".repeat(64));

        assertThatThrownBy(() -> service.verify(challenge.getId(), "123456", "127.0.0.1"))
                .isInstanceOf(ApiException.class);

        assertThat(challenge.getAttempts()).isEqualTo((short) 1);
        verify(totp).performDummyCheck();
        verify(attempts).saveAndFlush(any());
    }

    @Test
    void validTotpConsumesTheChallengeAndStoresTheAcceptedStep() {
        UserEntity user = new UserEntity("person@example.com", "USER");
        AuthChallengeEntity challenge = new AuthChallengeEntity(user.getId(), "h".repeat(64), Instant.now().plusSeconds(300));
        UserTotpEntity totpState = new UserTotpEntity(user.getId(), "cipher", true);
        when(challenges.findByIdForUpdate(challenge.getId())).thenReturn(Optional.of(challenge));
        when(users.findById(user.getId())).thenReturn(Optional.of(user));
        when(totpRepository.findByUserIdForUpdate(user.getId())).thenReturn(Optional.of(totpState));
        when(crypto.decrypt("cipher")).thenReturn("secret");
        when(totp.matchingStep(eq("secret"), eq("123456"), anyLong(), eq(-1L)))
                .thenReturn(OptionalLong.of(58));
        when(crypto.keyedHash("ip:127.0.0.1")).thenReturn("i".repeat(64));

        assertThat(service.verify(challenge.getId(), "123456", "127.0.0.1")).isSameAs(user);

        assertThat(challenge.getConsumedAt()).isNotNull();
        assertThat(totpState.getLastAcceptedStep()).isEqualTo(58);
        verify(attempts).saveAndFlush(any());
        verify(audit).record(user.getId(), "AUTH_LOGIN", "SUCCESS", "127.0.0.1");
    }

    @Test
    void tenthFailedCodeTemporarilyLocksAndNotifiesTheAccount() {
        UserEntity user = new UserEntity("person@example.com", "USER");
        AuthChallengeEntity challenge = new AuthChallengeEntity(user.getId(), "h".repeat(64), Instant.now().plusSeconds(300));
        UserTotpEntity totpState = new UserTotpEntity(user.getId(), "cipher", true);
        when(challenges.findByIdForUpdate(challenge.getId())).thenReturn(Optional.of(challenge));
        when(users.findById(user.getId())).thenReturn(Optional.of(user));
        when(totpRepository.findByUserIdForUpdate(user.getId())).thenReturn(Optional.of(totpState));
        when(crypto.decrypt("cipher")).thenReturn("secret");
        when(totp.matchingStep(eq("secret"), eq("000000"), anyLong(), eq(-1L))).thenReturn(OptionalLong.empty());
        when(recoveryCodes.consume(user.getId(), "000000")).thenReturn(false);
        when(attempts.countByUserIdAndSucceededFalseAndCreatedAtAfter(any(), any())).thenReturn(10L);
        when(crypto.keyedHash("ip:127.0.0.1")).thenReturn("i".repeat(64));

        assertThatThrownBy(() -> service.verify(challenge.getId(), "000000", "127.0.0.1"))
                .isInstanceOf(ApiException.class);

        assertThat(user.isLockedAt(Instant.now())).isTrue();
        verify(users).save(user);
        verify(notifications).sendLockNotice("person@example.com");
        verify(audit).record(user.getId(), "ACCOUNT_LOCK", "LOCKED", "127.0.0.1");
    }
}
