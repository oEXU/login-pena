package com.penapay.auth.service;

import com.penapay.auth.config.AuthCryptoService;
import com.penapay.auth.domain.RecoveryCodeEntity;
import com.penapay.auth.repository.RecoveryCodeRepository;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RecoveryCodeService {
    private final RecoveryCodeRepository repository;
    private final AuthCryptoService crypto;

    public RecoveryCodeService(RecoveryCodeRepository repository, AuthCryptoService crypto) {
        this.repository = repository; this.crypto = crypto;
    }

    @Transactional
    public List<String> replaceAll(UUID userId) {
        repository.deleteAllByUserId(userId);
        List<String> codes = new ArrayList<>(10);
        for (int i = 0; i < 10; i++) {
            String code = crypto.randomToken(16).toUpperCase(Locale.ROOT);
            codes.add(code);
            repository.save(new RecoveryCodeEntity(userId, codeHash(code)));
        }
        return List.copyOf(codes);
    }

    @Transactional
    public boolean consume(UUID userId, String code) {
        if (code == null || code.length() > 32) return false;
        return repository.findUnusedForUpdate(userId, codeHash(code))
                .map(entity -> { entity.use(); return true; }).orElse(false);
    }

    private String codeHash(String code) {
        return crypto.keyedHash("recovery:" + code.replace("-", "").trim().toUpperCase(Locale.ROOT));
    }
}
