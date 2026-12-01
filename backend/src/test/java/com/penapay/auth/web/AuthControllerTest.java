package com.penapay.auth.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.penapay.auth.domain.UserEntity;
import com.penapay.auth.repository.UserRepository;
import com.penapay.auth.service.AuthService;
import com.penapay.auth.service.TokenService;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.jwt.Jwt;

class AuthControllerTest {
    private final AuthService auth = org.mockito.Mockito.mock(AuthService.class);
    private final TokenService tokens = org.mockito.Mockito.mock(TokenService.class);
    private final UserRepository users = org.mockito.Mockito.mock(UserRepository.class);
    private final AuthController controller = new AuthController(auth, tokens, users);

    @Test
    void identifyNormalizesEmailAndUsesRemoteAddress() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("192.0.2.4");
        when(auth.identify("person@example.com", "192.0.2.4"))
                .thenReturn(new AuthService.IdentifyResult(UUID.randomUUID(), "generic", 300));

        var result = controller.identify(new AuthController.IdentifyRequest(" Person@Example.COM "), request);

        assertThat(result.message()).isEqualTo("generic");
        verify(auth).identify("person@example.com", "192.0.2.4");
    }

    @Test
    void verifiesThenIssuesSessionAndLogoutDelegatesToTokenService() {
        UserEntity user = new UserEntity("person@example.com", "USER");
        UUID challenge = UUID.randomUUID();
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("127.0.0.1");
        MockHttpServletResponse response = new MockHttpServletResponse();
        when(auth.verify(challenge, "123456", "127.0.0.1")).thenReturn(user);

        assertThat(controller.verify(new AuthController.VerifyRequest("123456", challenge), request, response))
                .containsKey("message");
        controller.logout(null, request, response);

        verify(tokens).issue(user, response, "127.0.0.1");
        verify(tokens).logout(null, response, "127.0.0.1");
    }

    @Test
    void refreshUsesRefreshCookieAndMeResolvesThePrincipal() {
        UUID userId = UUID.randomUUID();
        UserEntity user = new UserEntity("person@example.com", "USER");
        when(users.findById(userId)).thenReturn(Optional.of(user));
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("127.0.0.1");
        MockHttpServletResponse response = new MockHttpServletResponse();
        Jwt principal = Jwt.withTokenValue("access").header("alg", "RS256").subject(userId.toString()).build();

        controller.refresh("refresh-token", request, response);
        AuthController.MeResponse me = controller.me(principal);

        verify(tokens).rotate("refresh-token", response, "127.0.0.1");
        assertThat(me.email()).isEqualTo("person@example.com");
        assertThat(me.role()).isEqualTo("USER");
    }
}
