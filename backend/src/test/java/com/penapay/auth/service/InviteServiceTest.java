package com.penapay.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.penapay.auth.config.AuthCryptoService;
import com.penapay.auth.domain.UserEntity;
import com.penapay.auth.domain.UserInviteEntity;
import com.penapay.auth.domain.UserTotpEntity;
import com.penapay.auth.repository.RecoveryCodeRepository;
import com.penapay.auth.repository.RefreshTokenRepository;
import com.penapay.auth.repository.UserInviteRepository;
import com.penapay.auth.repository.UserRepository;
import com.penapay.auth.repository.UserTotpRepository;
import com.penapay.auth.web.ApiException;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class InviteServiceTest {
    private static final String RAW_TOKEN = "a".repeat(43);
    private static final String INVITE_HASH = "h".repeat(64);

    @Mock UserRepository users;
    @Mock UserInviteRepository invites;
    @Mock UserTotpRepository totpRepository;
    @Mock RecoveryCodeRepository recoveryRepository;
    @Mock RefreshTokenRepository refreshTokens;
    @Mock AuthCryptoService crypto;
    @Mock TotpService totp;
    @Mock RecoveryCodeService recoveryCodes;
    @Mock NotificationService notifications;
    @Mock AuditService audit;
    @Mock RateLimitService rateLimits;

    private InviteService service() {
        return new InviteService(users, invites, totpRepository, recoveryRepository, refreshTokens,
                crypto, totp, recoveryCodes, notifications, audit, rateLimits, "https://app.example/");
    }

    @Test
    void rejectsMalformedAndTamperedInviteTokens() {
        when(crypto.keyedHash(anyString())).thenReturn(INVITE_HASH);

        assertThatThrownBy(() -> service().setup("short", "127.0.0.1"))
                .isInstanceOf(ApiException.class);
        when(invites.findByTokenHashForUpdate(INVITE_HASH)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service().setup(RAW_TOKEN, "127.0.0.1"))
                .isInstanceOf(ApiException.class);
    }

    @Test
    void rejectsExpiredOrAlreadyUsedInvites() {
        when(crypto.keyedHash(anyString())).thenReturn(INVITE_HASH);
        UserInviteEntity expired = new UserInviteEntity(java.util.UUID.randomUUID(), INVITE_HASH, Instant.now().minusSeconds(1));
        when(invites.findByTokenHashForUpdate(INVITE_HASH)).thenReturn(Optional.of(expired));

        assertThatThrownBy(() -> service().setup(RAW_TOKEN, "127.0.0.1"))
                .isInstanceOf(ApiException.class);

        UserInviteEntity used = new UserInviteEntity(java.util.UUID.randomUUID(), INVITE_HASH, Instant.now().plusSeconds(300));
        used.use();
        when(invites.findByTokenHashForUpdate(INVITE_HASH)).thenReturn(Optional.of(used));
        assertThatThrownBy(() -> service().setup(RAW_TOKEN, "127.0.0.1"))
                .isInstanceOf(ApiException.class);
    }

    @Test
    void validInviteCreatesAnAuthenticatorUriAndQrCode() {
        UserEntity user = new UserEntity("person@example.com", "USER");
        UserInviteEntity invite = new UserInviteEntity(user.getId(), INVITE_HASH, Instant.now().plusSeconds(300));
        when(crypto.keyedHash(anyString())).thenReturn(INVITE_HASH);
        when(invites.findByTokenHashForUpdate(INVITE_HASH)).thenReturn(Optional.of(invite));
        when(users.findById(user.getId())).thenReturn(Optional.of(user));
        when(totpRepository.findByUserIdForUpdate(user.getId())).thenReturn(Optional.empty());
        when(totp.newSecret()).thenReturn("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
        when(crypto.encrypt(anyString())).thenReturn("cipher");
        when(totpRepository.save(any(UserTotpEntity.class))).thenAnswer(call -> call.getArgument(0));
        when(totp.otpAuthUri("Pena Pay", user.getEmail(), "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"))
                .thenReturn("otpauth://totp/PenaPay:person%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Pena%20Pay");

        InviteService.SetupResult result = service().setup(RAW_TOKEN, "127.0.0.1");

        assertThat(result.otpauthUri()).startsWith("otpauth://totp/");
        assertThat(result.qrCodeDataUrl()).startsWith("data:image/png;base64,");
        verify(audit).record(user.getId(), "TOTP_SETUP_STARTED", "SUCCESS", "127.0.0.1");
    }

    @Test
    void confirmationFailureDoesNotActivateTheAuthenticator() {
        UserEntity user = new UserEntity("person@example.com", "USER");
        UserInviteEntity invite = new UserInviteEntity(user.getId(), INVITE_HASH, Instant.now().plusSeconds(300));
        UserTotpEntity state = new UserTotpEntity(user.getId(), "cipher", false);
        when(crypto.keyedHash(anyString())).thenReturn(INVITE_HASH);
        when(invites.findByTokenHashForUpdate(INVITE_HASH)).thenReturn(Optional.of(invite));
        when(users.findById(user.getId())).thenReturn(Optional.of(user));
        when(totpRepository.findByUserIdForUpdate(user.getId())).thenReturn(Optional.of(state));
        when(crypto.decrypt("cipher")).thenReturn("secret");
        when(totp.matchingStep(anyString(), anyString(), anyLong(), org.mockito.ArgumentMatchers.eq(-1L)))
                .thenReturn(OptionalLong.empty());

        assertThatThrownBy(() -> service().confirm(RAW_TOKEN, "000000", "127.0.0.1"))
                .isInstanceOf(ApiException.class);

        assertThat(state.isConfirmed()).isFalse();
        assertThat(invite.isUsableAt(Instant.now())).isTrue();
        verify(audit).record(user.getId(), "TOTP_SETUP_CONFIRM", "FAILURE", "127.0.0.1");
    }

    @Test
    void successfulConfirmationActivatesTotpAndReturnsRecoveryCodes() {
        UserEntity user = new UserEntity("person@example.com", "USER");
        UserInviteEntity invite = new UserInviteEntity(user.getId(), INVITE_HASH, Instant.now().plusSeconds(300));
        UserTotpEntity state = new UserTotpEntity(user.getId(), "cipher", false);
        List<String> recovery = List.of("one", "two");
        when(crypto.keyedHash(anyString())).thenReturn(INVITE_HASH);
        when(invites.findByTokenHashForUpdate(INVITE_HASH)).thenReturn(Optional.of(invite));
        when(users.findById(user.getId())).thenReturn(Optional.of(user));
        when(totpRepository.findByUserIdForUpdate(user.getId())).thenReturn(Optional.of(state));
        when(crypto.decrypt("cipher")).thenReturn("secret");
        when(totp.matchingStep(anyString(), anyString(), anyLong(), org.mockito.ArgumentMatchers.eq(-1L)))
                .thenReturn(OptionalLong.of(99));
        when(recoveryCodes.replaceAll(user.getId())).thenReturn(recovery);

        assertThat(service().confirm(RAW_TOKEN, "123456", "127.0.0.1")).isEqualTo(recovery);

        assertThat(state.isConfirmed()).isTrue();
        assertThat(state.getLastAcceptedStep()).isEqualTo(99);
        assertThat(invite.isUsableAt(Instant.now())).isFalse();
        verify(audit).record(user.getId(), "TOTP_SETUP_CONFIRM", "SUCCESS", "127.0.0.1");
    }
}
