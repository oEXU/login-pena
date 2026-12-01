package com.penapay.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.penapay.auth.config.AuthCryptoService;
import com.penapay.auth.domain.RefreshTokenEntity;
import com.penapay.auth.domain.UserEntity;
import com.penapay.auth.repository.RefreshTokenRepository;
import com.penapay.auth.repository.UserRepository;
import com.penapay.auth.web.ApiException;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpHeaders;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;

@ExtendWith(MockitoExtension.class)
class TokenServiceTest {
    @Mock RefreshTokenRepository refreshTokens;
    @Mock UserRepository users;
    @Mock AuthCryptoService crypto;
    @Mock JwtEncoder jwtEncoder;
    @Mock AuditService audit;

    private TokenService service() {
        return new TokenService(refreshTokens, users, crypto, jwtEncoder, audit,
                "https://auth.example", Duration.ofMinutes(15), Duration.ofDays(14));
    }

    private Jwt accessToken() {
        Instant now = Instant.now();
        return Jwt.withTokenValue("signed-access-token").header("alg", "RS256")
                .issuedAt(now).expiresAt(now.plusSeconds(900)).build();
    }

    @Test
    void rotatesRefreshTokenAndSetsSecureHttpOnlyCookies() {
        UUID familyId = UUID.randomUUID();
        UserEntity user = new UserEntity("person@example.com", "USER");
        RefreshTokenEntity old = new RefreshTokenEntity(user.getId(), familyId, "old-hash", Instant.now().plusSeconds(3600));
        HttpServletResponse response = org.mockito.Mockito.mock(HttpServletResponse.class);
        when(crypto.keyedHash("refresh:old-token")).thenReturn("old-hash");
        when(crypto.keyedHash("refresh:new-token")).thenReturn("new-hash");
        when(crypto.randomToken(32)).thenReturn("new-token");
        when(refreshTokens.findByTokenHashForUpdate("old-hash")).thenReturn(Optional.of(old));
        when(users.findById(user.getId())).thenReturn(Optional.of(user));
        when(jwtEncoder.encode(any(JwtEncoderParameters.class))).thenReturn(accessToken());

        service().rotate("old-token", response, "127.0.0.1");

        assertThat(old.getRevokedAt()).isNotNull();
        ArgumentCaptor<String> cookies = ArgumentCaptor.forClass(String.class);
        verify(response, times(2)).addHeader(eq(HttpHeaders.SET_COOKIE), cookies.capture());
        assertThat(cookies.getAllValues()).allSatisfy(cookie -> {
            assertThat(cookie).contains("HttpOnly", "Secure", "SameSite=Strict");
        });
        verify(refreshTokens, times(2)).saveAndFlush(any(RefreshTokenEntity.class));
        verify(audit).record(user.getId(), "AUTH_REFRESH", "ROTATED", "127.0.0.1");
    }

    @Test
    void refreshTokenReuseRevokesItsFamily() {
        UUID familyId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        RefreshTokenEntity reused = new RefreshTokenEntity(userId, familyId, "token-hash", Instant.now().plusSeconds(3600));
        reused.revoke();
        when(crypto.keyedHash("refresh:reused-token")).thenReturn("token-hash");
        when(refreshTokens.findByTokenHashForUpdate("token-hash")).thenReturn(Optional.of(reused));

        assertThatThrownBy(() -> service().rotate("reused-token", org.mockito.Mockito.mock(HttpServletResponse.class), null))
                .isInstanceOf(ApiException.class);

        verify(refreshTokens).revokeFamily(familyId);
        verify(audit).record(userId, "AUTH_REFRESH_REUSE", "REVOKED", null);
        verify(users, never()).findById(any());
    }

    @Test
    void expiredRefreshTokenIsRevokedAndCannotBeRotated() {
        UUID familyId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        RefreshTokenEntity expired = new RefreshTokenEntity(userId, familyId, "token-hash", Instant.now().minusSeconds(1));
        when(crypto.keyedHash("refresh:expired-token")).thenReturn("token-hash");
        when(refreshTokens.findByTokenHashForUpdate("token-hash")).thenReturn(Optional.of(expired));

        assertThatThrownBy(() -> service().rotate("expired-token", org.mockito.Mockito.mock(HttpServletResponse.class), null))
                .isInstanceOf(ApiException.class);

        verify(refreshTokens).revokeFamily(familyId);
        verify(audit).record(userId, "AUTH_REFRESH", "EXPIRED", null);
    }

    @Test
    void alteredRefreshTokenDoesNotResolveToASession() {
        when(crypto.keyedHash("refresh:altered-token")).thenReturn("unknown-hash");
        when(refreshTokens.findByTokenHashForUpdate("unknown-hash")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service().rotate("altered-token", org.mockito.Mockito.mock(HttpServletResponse.class), null))
                .isInstanceOf(ApiException.class);

        verify(refreshTokens, never()).revokeFamily(any());
    }

    @Test
    void logoutClearsCookiesEvenWhenNoRefreshTokenWasProvided() {
        HttpServletResponse response = org.mockito.Mockito.mock(HttpServletResponse.class);

        service().logout(null, response, "127.0.0.1");

        ArgumentCaptor<String> cookies = ArgumentCaptor.forClass(String.class);
        verify(response, times(2)).addHeader(eq(HttpHeaders.SET_COOKIE), cookies.capture());
        assertThat(cookies.getAllValues()).allSatisfy(cookie -> {
            assertThat(cookie).contains("Max-Age=0", "HttpOnly", "Secure", "SameSite=Strict");
        });
        verify(refreshTokens, never()).findByTokenHashForUpdate(any());
    }
}
