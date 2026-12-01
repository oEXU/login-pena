package com.penapay.auth.service;

import com.penapay.auth.config.AuthCryptoService;
import com.penapay.auth.domain.RefreshTokenEntity;
import com.penapay.auth.domain.UserEntity;
import com.penapay.auth.repository.RefreshTokenRepository;
import com.penapay.auth.repository.UserRepository;
import com.penapay.auth.web.ApiException;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class TokenService {
    private final RefreshTokenRepository refreshTokens;
    private final UserRepository users;
    private final AuthCryptoService crypto;
    private final JwtEncoder jwtEncoder;
    private final AuditService audit;
    private final String issuer;
    private final Duration accessTtl;
    private final Duration refreshTtl;

    public TokenService(RefreshTokenRepository refreshTokens, UserRepository users, AuthCryptoService crypto,
                        JwtEncoder jwtEncoder, AuditService audit, @Value("${auth.issuer}") String issuer,
                        @Value("${auth.access-ttl}") Duration accessTtl,
                        @Value("${auth.refresh-ttl}") Duration refreshTtl) {
        this.refreshTokens = refreshTokens; this.users = users; this.crypto = crypto;
        this.jwtEncoder = jwtEncoder; this.audit = audit; this.issuer = issuer;
        this.accessTtl = accessTtl; this.refreshTtl = refreshTtl;
    }

    @Transactional
    public void issue(UserEntity user, HttpServletResponse response, String ipAddress) {
        UUID familyId = UUID.randomUUID();
        setAccessCookie(user, familyId, response);
        createRefreshToken(user.getId(), familyId, response);
        audit.record(user.getId(), "AUTH_SESSION_ISSUED", "SUCCESS", ipAddress);
    }

    @Transactional(noRollbackFor = ApiException.class)
    public void rotate(String rawToken, HttpServletResponse response, String ipAddress) {
        if (rawToken == null || rawToken.isBlank()) throw ApiException.unauthorized();
        RefreshTokenEntity token = refreshTokens.findByTokenHashForUpdate(crypto.keyedHash("refresh:" + rawToken))
                .orElseThrow(ApiException::unauthorized);
        Instant now = Instant.now();
        if (token.getRevokedAt() != null) {
            refreshTokens.revokeFamily(token.getFamilyId());
            audit.record(token.getUserId(), "AUTH_REFRESH_REUSE", "REVOKED", ipAddress);
            throw ApiException.unauthorized();
        }
        if (!token.getExpiresAt().isAfter(now)) {
            refreshTokens.revokeFamily(token.getFamilyId());
            audit.record(token.getUserId(), "AUTH_REFRESH", "EXPIRED", ipAddress);
            throw ApiException.unauthorized();
        }
        UserEntity user = users.findById(token.getUserId()).filter(UserEntity::isEnabled).orElse(null);
        if (user == null || user.isLockedAt(now)) {
            refreshTokens.revokeFamily(token.getFamilyId());
            throw ApiException.unauthorized();
        }
        NewRefresh replacement = createRefreshRecord(user.getId(), token.getFamilyId());
        refreshTokens.saveAndFlush(replacement.entity());
        token.replacedBy(replacement.entity().getId());
        refreshTokens.saveAndFlush(token);
        setCookies(user, token.getFamilyId(), replacement.entity(), replacement.rawToken(), response);
        audit.record(user.getId(), "AUTH_REFRESH", "ROTATED", ipAddress);
    }

    @Transactional(noRollbackFor = ApiException.class)
    public void logout(String rawToken, HttpServletResponse response, String ipAddress) {
        if (rawToken != null && !rawToken.isBlank()) {
            refreshTokens.findByTokenHashForUpdate(crypto.keyedHash("refresh:" + rawToken)).ifPresent(token -> {
                token.revoke();
                audit.record(token.getUserId(), "AUTH_LOGOUT", "SUCCESS", ipAddress);
            });
        }
        clearCookies(response);
    }

    @Transactional
    public void revokeAll(UUID userId) {
        refreshTokens.revokeUser(userId);
    }

    private void createRefreshToken(UUID userId, UUID familyId, HttpServletResponse response) {
        NewRefresh created = createRefreshRecord(userId, familyId);
        refreshTokens.save(created.entity());
        response.addHeader(HttpHeaders.SET_COOKIE, cookie("PENA_REFRESH", created.rawToken(), "/api/auth", refreshTtl).toString());
    }

    private NewRefresh createRefreshRecord(UUID userId, UUID familyId) {
        String rawToken = crypto.randomToken(32);
        RefreshTokenEntity entity = new RefreshTokenEntity(userId, familyId,
                crypto.keyedHash("refresh:" + rawToken), Instant.now().plus(refreshTtl));
        return new NewRefresh(entity, rawToken);
    }

    private void setCookies(UserEntity user, UUID familyId, RefreshTokenEntity replacement, String rawToken, HttpServletResponse response) {
        setAccessCookie(user, familyId, response);
        response.addHeader(HttpHeaders.SET_COOKIE, cookie("PENA_REFRESH", rawToken, "/api/auth", refreshTtl).toString());
    }

    private void setAccessCookie(UserEntity user, UUID familyId, HttpServletResponse response) {
        Instant issuedAt = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder().issuer(issuer).subject(user.getId().toString())
                .issuedAt(issuedAt).expiresAt(issuedAt.plus(accessTtl))
                .claim("roles", List.of("ROLE_" + user.getRole()))
                .claim("sid", familyId.toString()).build();
        String accessToken = jwtEncoder.encode(JwtEncoderParameters.from(
                JwsHeader.with(SignatureAlgorithm.RS256).keyId("pena-auth-rsa").build(), claims)).getTokenValue();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie("PENA_ACCESS", accessToken, "/api", accessTtl).toString());
    }

    private ResponseCookie cookie(String name, String value, String path, Duration maxAge) {
        return ResponseCookie.from(name, value).httpOnly(true).secure(true).sameSite("Strict")
                .path(path).maxAge(maxAge).build();
    }

    private void clearCookies(HttpServletResponse response) {
        response.addHeader(HttpHeaders.SET_COOKIE, cookie("PENA_ACCESS", "", "/api", Duration.ZERO).toString());
        response.addHeader(HttpHeaders.SET_COOKIE, cookie("PENA_REFRESH", "", "/api/auth", Duration.ZERO).toString());
    }

    private record NewRefresh(RefreshTokenEntity entity, String rawToken) { }
}
