package com.penapay.auth.service;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.penapay.auth.config.AuthCryptoService;
import com.penapay.auth.domain.AuditLogEntity;
import com.penapay.auth.repository.AuditLogRepository;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class AuditServiceTest {
    @Mock AuditLogRepository repository;
    @Mock AuthCryptoService crypto;

    @Test
    void storesOnlyKeyedIpFingerprintsAndAllowsMissingIp() {
        UUID userId = UUID.randomUUID();
        when(crypto.keyedHash("ip:127.0.0.1")).thenReturn("f".repeat(64));
        AuditService audit = new AuditService(repository, crypto);

        audit.record(userId, "AUTH_LOGIN", "SUCCESS", "127.0.0.1");
        audit.record(null, "AUTH_IDENTIFY", "ACCEPTED", " ");

        verify(repository, times(2)).save(any(AuditLogEntity.class));
        verify(crypto, times(1)).keyedHash("ip:127.0.0.1");
    }
}
