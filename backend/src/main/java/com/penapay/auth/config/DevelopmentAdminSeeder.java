package com.penapay.auth.config;

import com.penapay.auth.domain.UserEntity;
import com.penapay.auth.domain.UserTotpEntity;
import com.penapay.auth.repository.UserRepository;
import com.penapay.auth.repository.UserTotpRepository;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

@Configuration
@Profile({"dev", "test"})
public class DevelopmentAdminSeeder {
    @Bean
    ApplicationRunner seedDevelopmentAdmin(UserRepository users, UserTotpRepository totpRepository,
                                           AuthCryptoService crypto,
                                           @Value("${auth.test-admin-email}") String adminEmail,
                                           @Value("${auth.test-admin-totp-secret}") String adminSecret) {
        return args -> {
            if (adminSecret == null || !adminSecret.toUpperCase(Locale.ROOT).matches("[A-Z2-7]{32,64}"))
                throw new IllegalStateException("TEST_ADMIN_TOTP_SECRET must be a generated Base32 secret of at least 160 bits.");
            UserEntity user = users.findByEmailIgnoreCase(adminEmail).orElseGet(() -> users.save(new UserEntity(adminEmail, "ADMIN")));
            if (!"ADMIN".equals(user.getRole()) || !user.isEnabled())
                throw new IllegalStateException("The development admin account is not an enabled admin.");
            if (totpRepository.findByUserId(user.getId()).isEmpty())
                totpRepository.save(new UserTotpEntity(user.getId(), crypto.encrypt(adminSecret.toUpperCase(Locale.ROOT)), true));
        };
    }
}
