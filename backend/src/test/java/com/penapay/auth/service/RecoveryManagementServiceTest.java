package com.penapay.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.penapay.auth.config.AuthCryptoService;
import com.penapay.auth.domain.UserTotpEntity;
import com.penapay.auth.repository.UserTotpRepository;
import com.penapay.auth.web.ApiException;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class RecoveryManagementServiceTest {
    @Mock UserTotpRepository totpRepository;
    @Mock AuthCryptoService crypto;
    @Mock TotpService totp;
    @Mock RecoveryCodeService recoveryCodes;
    @Mock AuditService audit;

    @Test
    void validTotpReplacesRecoveryCodesAndConsumesTheStep() {
        UUID userId = UUID.randomUUID();
        UserTotpEntity state = new UserTotpEntity(userId, "cipher", true);
        when(totpRepository.findByUserIdForUpdate(userId)).thenReturn(Optional.of(state));
        when(crypto.decrypt("cipher")).thenReturn("secret");
        when(totp.matchingStep(eq("secret"), eq("123456"), anyLong(), eq(-1L))).thenReturn(OptionalLong.of(71));
        when(recoveryCodes.replaceAll(userId)).thenReturn(List.of("one", "two"));

        assertThat(new RecoveryManagementService(totpRepository, crypto, totp, recoveryCodes, audit)
                .regenerate(userId, "123456", "127.0.0.1")).containsExactly("one", "two");

        assertThat(state.getLastAcceptedStep()).isEqualTo(71);
        verify(audit).record(userId, "RECOVERY_CODES_REGENERATE", "SUCCESS", "127.0.0.1");
    }

    @Test
    void wrongTotpDoesNotRegenerateRecoveryCodes() {
        UUID userId = UUID.randomUUID();
        UserTotpEntity state = new UserTotpEntity(userId, "cipher", true);
        when(totpRepository.findByUserIdForUpdate(userId)).thenReturn(Optional.of(state));
        when(crypto.decrypt("cipher")).thenReturn("secret");
        when(totp.matchingStep(eq("secret"), eq("000000"), anyLong(), eq(-1L))).thenReturn(OptionalLong.empty());

        assertThatThrownBy(() -> new RecoveryManagementService(totpRepository, crypto, totp, recoveryCodes, audit)
                .regenerate(userId, "000000", "127.0.0.1")).isInstanceOf(ApiException.class);

        verify(recoveryCodes, org.mockito.Mockito.never()).replaceAll(userId);
        verify(audit).record(userId, "RECOVERY_CODES_REGENERATE", "FAILURE", "127.0.0.1");
    }

    @Test
    void unconfirmedAuthenticatorCannotRegenerateCodes() {
        UUID userId = UUID.randomUUID();
        when(totpRepository.findByUserIdForUpdate(userId))
                .thenReturn(Optional.of(new UserTotpEntity(userId, "cipher", false)));

        assertThatThrownBy(() -> new RecoveryManagementService(totpRepository, crypto, totp, recoveryCodes, audit)
                .regenerate(userId, "123456", "127.0.0.1")).isInstanceOf(ApiException.class);
    }
}
