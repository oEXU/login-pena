package com.penapay.auth.service;

import com.penapay.auth.config.AuthCryptoService;
import com.penapay.auth.domain.UserTotpEntity;
import com.penapay.auth.repository.UserTotpRepository;
import com.penapay.auth.web.ApiException;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RecoveryManagementService {
    private final UserTotpRepository totpRepository;
    private final AuthCryptoService crypto;
    private final TotpService totp;
    private final RecoveryCodeService recoveryCodes;
    private final AuditService audit;

    public RecoveryManagementService(UserTotpRepository totpRepository, AuthCryptoService crypto, TotpService totp,
                                    RecoveryCodeService recoveryCodes, AuditService audit) {
        this.totpRepository = totpRepository; this.crypto = crypto; this.totp = totp;
        this.recoveryCodes = recoveryCodes; this.audit = audit;
    }

    @Transactional
    public List<String> regenerate(UUID userId, String code, String ipAddress) {
        UserTotpEntity state = totpRepository.findByUserIdForUpdate(userId).orElseThrow(ApiException::unauthorized);
        if (!state.isConfirmed()) throw ApiException.unauthorized();
        var step = totp.matchingStep(crypto.decrypt(state.getSecretCiphertext()), code,
                Instant.now().getEpochSecond(), state.getLastAcceptedStep());
        if (step.isEmpty()) {
            audit.record(userId, "RECOVERY_CODES_REGENERATE", "FAILURE", ipAddress);
            throw ApiException.unauthorized();
        }
        state.accept(step.getAsLong());
        List<String> codes = recoveryCodes.replaceAll(userId);
        audit.record(userId, "RECOVERY_CODES_REGENERATE", "SUCCESS", ipAddress);
        return codes;
    }
}
