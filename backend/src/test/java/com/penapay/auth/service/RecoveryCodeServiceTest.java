package com.penapay.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.penapay.auth.config.AuthCryptoService;
import com.penapay.auth.domain.RecoveryCodeEntity;
import com.penapay.auth.repository.RecoveryCodeRepository;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class RecoveryCodeServiceTest {
    @Mock RecoveryCodeRepository repository;
    @Mock AuthCryptoService crypto;
    @InjectMocks RecoveryCodeService service;

    @Test
    void replacesRecoveryCodesWithTenHashedValues() {
        UUID userId = UUID.randomUUID();
        when(crypto.randomToken(16)).thenReturn("new-recovery-code");
        when(crypto.keyedHash(any())).thenReturn("h".repeat(64));

        var codes = service.replaceAll(userId);

        assertThat(codes).hasSize(10).allMatch("NEW-RECOVERY-CODE"::equals);
        verify(repository).deleteAllByUserId(userId);
        ArgumentCaptor<RecoveryCodeEntity> stored = ArgumentCaptor.forClass(RecoveryCodeEntity.class);
        verify(repository, org.mockito.Mockito.times(10)).save(stored.capture());
        assertThat(stored.getAllValues()).allSatisfy(entity -> {
            assertThat(entity.getUserId()).isEqualTo(userId);
            assertThat(entity.getCodeHash()).isEqualTo("h".repeat(64));
            assertThat(entity.getCodeHash()).isNotEqualTo("NEW-RECOVERY-CODE");
        });
    }

    @Test
    void consumesOneCodeAfterNormalizingItAndRejectsMalformedValues() {
        UUID userId = UUID.randomUUID();
        RecoveryCodeEntity stored = new RecoveryCodeEntity(userId, "h".repeat(64));
        when(crypto.keyedHash("recovery:ABC123")).thenReturn("h".repeat(64));
        when(repository.findUnusedForUpdate(userId, "h".repeat(64))).thenReturn(Optional.of(stored));

        assertThat(service.consume(userId, " abc-123 ")).isTrue();
        assertThat(stored.isUnused()).isFalse();
        assertThat(service.consume(userId, null)).isFalse();
        assertThat(service.consume(userId, "x".repeat(33))).isFalse();
        verify(repository).findUnusedForUpdate(eq(userId), eq("h".repeat(64)));
    }
}
