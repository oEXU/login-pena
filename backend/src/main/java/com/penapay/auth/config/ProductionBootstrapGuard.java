package com.penapay.auth.config;

import com.penapay.auth.repository.UserRepository;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

@Configuration
@Profile("prod")
public class ProductionBootstrapGuard {
    @Bean
    ApplicationRunner rejectDevelopmentAdmin(UserRepository users) {
        return args -> {
            if (users.existsByEmailIgnoreCase("admin@admin.com"))
                throw new IllegalStateException("Remove admin@admin.com before starting with the prod profile.");
        };
    }
}
