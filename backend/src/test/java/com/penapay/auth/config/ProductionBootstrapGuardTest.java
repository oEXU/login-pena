package com.penapay.auth.config;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.penapay.auth.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.boot.DefaultApplicationArguments;

class ProductionBootstrapGuardTest {
    private final ProductionBootstrapGuard guard = new ProductionBootstrapGuard();

    @Test
    void refusesProductionStartupWhenDevelopmentAdminExists() {
        UserRepository users = mock(UserRepository.class);
        when(users.existsByEmailIgnoreCase("admin@admin.com")).thenReturn(true);

        assertThatThrownBy(() -> guard.rejectDevelopmentAdmin(users).run(new DefaultApplicationArguments()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Remove admin@admin.com");
    }

    @Test
    void allowsProductionStartupWhenDevelopmentAdminWasRemoved() {
        UserRepository users = mock(UserRepository.class);
        when(users.existsByEmailIgnoreCase("admin@admin.com")).thenReturn(false);

        assertThatCode(() -> guard.rejectDevelopmentAdmin(users).run(new DefaultApplicationArguments()))
                .doesNotThrowAnyException();
    }
}
