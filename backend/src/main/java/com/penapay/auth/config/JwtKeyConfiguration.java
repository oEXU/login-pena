package com.penapay.auth.config;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.penapay.auth.repository.RefreshTokenRepository;
import java.time.Instant;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

@Configuration
public class JwtKeyConfiguration {
    @Bean
    KeyPairConfig keyPairConfig(@Value("${auth.jwt-private-key}") String privatePem,
                                @Value("${auth.jwt-public-key}") String publicPem) {
        try {
            KeyFactory factory = KeyFactory.getInstance("RSA");
            byte[] privateBytes = pemBytes(privatePem, "PRIVATE KEY");
            byte[] publicBytes = pemBytes(publicPem, "PUBLIC KEY");
            RSAPrivateKey privateKey = (RSAPrivateKey) factory.generatePrivate(new PKCS8EncodedKeySpec(privateBytes));
            RSAPublicKey publicKey = (RSAPublicKey) factory.generatePublic(new X509EncodedKeySpec(publicBytes));
            if (privateKey.getModulus().bitLength() < 2048 || publicKey.getModulus().bitLength() < 2048) {
                throw new IllegalStateException("JWT RSA keys must be at least 2048 bits.");
            }
            return new KeyPairConfig(privateKey, publicKey);
        } catch (IllegalArgumentException | java.security.GeneralSecurityException exception) {
            throw new IllegalStateException("AUTH_JWT_PRIVATE_KEY and AUTH_JWT_PUBLIC_KEY must be valid PKCS#8/X.509 PEM keys.");
        }
    }

    @Bean
    JwtEncoder jwtEncoder(KeyPairConfig keys) {
        RSAKey jwk = new RSAKey.Builder(keys.publicKey()).privateKey(keys.privateKey()).keyID("pena-auth-rsa").build();
        JWKSource<SecurityContext> source = new ImmutableJWKSet<>(new JWKSet(jwk));
        return new NimbusJwtEncoder(source);
    }

    @Bean
    JwtDecoder jwtDecoder(KeyPairConfig keys, @Value("${auth.issuer}") String issuer,
                          RefreshTokenRepository refreshTokens) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey(keys.publicKey()).build();
        OAuth2TokenValidator<org.springframework.security.oauth2.jwt.Jwt> issuerValidator = JwtValidators.createDefaultWithIssuer(issuer);
        OAuth2TokenValidator<org.springframework.security.oauth2.jwt.Jwt> sessionValidator = jwt -> {
            try {
                UUID familyId = UUID.fromString(jwt.getClaimAsString("sid"));
                UUID userId = UUID.fromString(jwt.getSubject());
                boolean active = refreshTokens.existsByFamilyIdAndUserIdAndRevokedAtIsNullAndExpiresAtAfter(
                        familyId, userId, Instant.now());
                return active ? OAuth2TokenValidatorResult.success()
                        : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "Session is revoked.", null));
            } catch (RuntimeException exception) {
                return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "Session is invalid.", null));
            }
        };
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(issuerValidator, sessionValidator));
        return decoder;
    }

    private static byte[] pemBytes(String pem, String label) {
        if (pem == null || pem.isBlank()) throw new IllegalStateException("JWT signing keys must be configured.");
        String normalized = pem.replace("\\n", "\n")
                .replace("-----BEGIN " + label + "-----", "")
                .replace("-----END " + label + "-----", "")
                .replaceAll("\\s", "");
        return Base64.getDecoder().decode(normalized.getBytes(StandardCharsets.US_ASCII));
    }

    record KeyPairConfig(RSAPrivateKey privateKey, RSAPublicKey publicKey) { }
}
