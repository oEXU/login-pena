package com.penapay.auth.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.penapay.auth.service.RateLimitService;
import com.penapay.auth.web.ApiException;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

@Testcontainers(disabledWithoutDocker = true)
class RateLimitServiceIntegrationTest {
    @Container
    private static final GenericContainer<?> VALKEY = new GenericContainer<>(DockerImageName.parse("valkey/valkey:9.2.1-alpine"))
            .withExposedPorts(6379);

    @Test
    void appliesEmailLimitAcrossDifferentIpsAndReturnsBackoff() {
        LettuceConnectionFactory connectionFactory = new LettuceConnectionFactory(VALKEY.getHost(), VALKEY.getMappedPort(6379));
        connectionFactory.afterPropertiesSet();
        try {
            StringRedisTemplate redis = new StringRedisTemplate(connectionFactory);
            redis.afterPropertiesSet();
            AuthCryptoService crypto = new AuthCryptoService(Base64.getEncoder().encodeToString(new byte[32]));
            crypto.initialize();
            RateLimitService limits = new RateLimitService(redis, crypto);

            for (int attempt = 1; attempt <= 12; attempt++) {
                limits.identify("192.0.2." + attempt, "same@example.com");
            }

            assertThatThrownBy(() -> limits.identify("198.51.100.80", "same@example.com"))
                    .isInstanceOf(ApiException.class)
                    .satisfies(error -> assertThat(((ApiException) error).getRetryAfterMillis()).isPositive());
            for (int attempt = 1; attempt <= 10; attempt++) {
                limits.verify("203.0.113." + attempt, "same-account-email-hash", "same-account-id");
            }
            assertThatThrownBy(() -> limits.verify("203.0.113.99", "same-account-email-hash", "same-account-id"))
                    .isInstanceOf(ApiException.class)
                    .satisfies(error -> assertThat(((ApiException) error).getRetryAfterMillis()).isPositive());
        } finally {
            connectionFactory.destroy();
        }
    }
}
