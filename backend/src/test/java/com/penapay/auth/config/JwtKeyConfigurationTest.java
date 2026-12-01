package com.penapay.auth.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.penapay.auth.repository.RefreshTokenRepository;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtValidationException;

class JwtKeyConfigurationTest {
    private static KeyPair pair;
    private final JwtKeyConfiguration configuration = new JwtKeyConfiguration();

    @BeforeAll
    static void generateKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        pair = generator.generateKeyPair();
    }

    private JwtKeyConfiguration.KeyPairConfig keys() {
        return new JwtKeyConfiguration.KeyPairConfig((RSAPrivateKey) pair.getPrivate(), (RSAPublicKey) pair.getPublic());
    }

    private String pem(String label, byte[] bytes) {
        return "-----BEGIN " + label + "-----\n" + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(bytes)
                + "\n-----END " + label + "-----";
    }

    @Test
    void parsesPkcs8AndX509PemKeysAndRejectsMalformedKeys() {
        JwtKeyConfiguration.KeyPairConfig parsed = configuration.keyPairConfig(
                pem("PRIVATE KEY", pair.getPrivate().getEncoded()), pem("PUBLIC KEY", pair.getPublic().getEncoded()));

        assertThat(parsed.privateKey().getModulus()).isEqualTo(parsed.publicKey().getModulus());
        assertThatThrownBy(() -> configuration.keyPairConfig("not a PEM", "also not a PEM"))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void decoderRejectsJwtAfterItsRefreshSessionHasBeenRevoked() {
        RefreshTokenRepository refreshTokens = mock(RefreshTokenRepository.class);
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        String token = issueToken(userId, familyId);
        when(refreshTokens.existsByFamilyIdAndUserIdAndRevokedAtIsNullAndExpiresAtAfter(eq(familyId), eq(userId), any(Instant.class)))
                .thenReturn(false);
        var decoder = configuration.jwtDecoder(keys(), "https://auth.example", refreshTokens);

        assertThatThrownBy(() -> decoder.decode(token)).isInstanceOf(JwtValidationException.class);
    }

    @Test
    void decoderAcceptsJwtOnlyWhileItsRefreshFamilyIsActive() {
        RefreshTokenRepository refreshTokens = mock(RefreshTokenRepository.class);
        UUID userId = UUID.randomUUID();
        UUID familyId = UUID.randomUUID();
        String token = issueToken(userId, familyId);
        when(refreshTokens.existsByFamilyIdAndUserIdAndRevokedAtIsNullAndExpiresAtAfter(eq(familyId), eq(userId), any(Instant.class)))
                .thenReturn(true);
        var decoder = configuration.jwtDecoder(keys(), "https://auth.example", refreshTokens);

        assertThat(decoder.decode(token).getSubject()).isEqualTo(userId.toString());
    }

    private String issueToken(UUID userId, UUID familyId) {
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder().issuer("https://auth.example").subject(userId.toString())
                .issuedAt(now).expiresAt(now.plusSeconds(300)).claim("sid", familyId.toString()).build();
        return configuration.jwtEncoder(keys()).encode(JwtEncoderParameters.from(
                org.springframework.security.oauth2.jwt.JwsHeader.with(SignatureAlgorithm.RS256)
                        .keyId("pena-auth-rsa").build(), claims)).getTokenValue();
    }
}
