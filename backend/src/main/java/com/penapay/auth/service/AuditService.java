package com.penapay.auth.service;

import com.penapay.auth.config.AuthCryptoService;
import com.penapay.auth.domain.AuditLogEntity;
import com.penapay.auth.repository.AuditLogRepository;
import java.util.UUID;
import org.springframework.stereotype.Service;

@Service
public class AuditService {
    private final AuditLogRepository repository;
    private final AuthCryptoService crypto;

    public AuditService(AuditLogRepository repository, AuthCryptoService crypto) {
        this.repository = repository; this.crypto = crypto;
    }

    public void record(UUID userId, String event, String outcome, String ipAddress) {
        String ipHash = ipAddress == null || ipAddress.isBlank() ? null : crypto.keyedHash("ip:" + ipAddress);
        repository.save(new AuditLogEntity(userId, event, outcome, ipHash));
    }
}
