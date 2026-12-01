package com.penapay.auth.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;

import com.penapay.auth.service.InviteService;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;

class AdminControllerTest {
    @Test
    void inviteAndRecoveryUseAdminPrincipalAndRequestAddress() {
        InviteService invites = org.mockito.Mockito.mock(InviteService.class);
        AdminController controller = new AdminController(invites);
        UUID adminId = UUID.randomUUID();
        UUID targetUserId = UUID.randomUUID();
        Jwt principal = Jwt.withTokenValue("access").header("alg", "RS256").subject(adminId.toString()).build();
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("192.0.2.40");

        assertThat(controller.invite(new AdminController.InviteRequest(" Person@Example.COM "), principal, request))
                .containsKey("message");
        controller.recover(targetUserId, principal, request);

        verify(invites).invite("person@example.com", "192.0.2.40", adminId);
        verify(invites).resetAndInvite(targetUserId, "192.0.2.40", adminId);
    }
}
