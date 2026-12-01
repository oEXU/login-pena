package com.penapay.auth.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.penapay.auth.service.InviteService;
import com.penapay.auth.service.RecoveryManagementService;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;

class TwoFactorControllerTest {
    private final InviteService invites = org.mockito.Mockito.mock(InviteService.class);
    private final RecoveryManagementService recovery = org.mockito.Mockito.mock(RecoveryManagementService.class);
    private final TwoFactorController controller = new TwoFactorController(invites, recovery);

    @Test
    void setupAndConfirmationDelegateToInviteService() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("127.0.0.1");
        when(invites.setup("a".repeat(43), "127.0.0.1"))
                .thenReturn(new InviteService.SetupResult("otpauth://...", "data:image/png;base64,AA=="));
        when(invites.confirm("a".repeat(43), "123456", "127.0.0.1")).thenReturn(List.of("recovery"));

        assertThat(controller.setup(new TwoFactorController.InviteTokenRequest("a".repeat(43)), request).qrCodeDataUrl())
                .startsWith("data:image/png");
        assertThat(controller.confirm(new TwoFactorController.ConfirmRequest("a".repeat(43), "123456"), request)
                .get("recoveryCodes")).containsExactly("recovery");

        verify(invites).setup("a".repeat(43), "127.0.0.1");
        verify(invites).confirm("a".repeat(43), "123456", "127.0.0.1");
    }

    @Test
    void recoveryRegenerationUsesAuthenticatedUserId() {
        UUID userId = UUID.randomUUID();
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("127.0.0.1");
        Jwt principal = Jwt.withTokenValue("access").header("alg", "RS256").subject(userId.toString()).build();
        when(recovery.regenerate(userId, "123456", "127.0.0.1")).thenReturn(List.of("new-code"));

        assertThat(controller.regenerate(new TwoFactorController.RegenerateRequest("123456"), principal, request)
                .get("recoveryCodes")).containsExactly("new-code");
        verify(recovery).regenerate(userId, "123456", "127.0.0.1");
    }
}
