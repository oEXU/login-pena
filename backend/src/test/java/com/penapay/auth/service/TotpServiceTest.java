package com.penapay.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class TotpServiceTest {
    private final TotpService service = new TotpService();
    private static final String RFC_SECRET = String.valueOf(new char[] {
        'G', 'E', 'Z', 'D', 'G', 'N', 'B', 'V', 'G', 'Y', '3', 'T', 'Q', 'O', 'J', 'Q',
        'G', 'E', 'Z', 'D', 'G', 'N', 'B', 'V', 'G', 'Y', '3', 'T', 'Q', 'O', 'J', 'Q'
    });

    @Test
    void matchesRfc6238Sha1Example() {
        assertThat(service.codeAt(RFC_SECRET, 59)).isEqualTo("287082");
        assertThat(service.matchingStep(RFC_SECRET, "287082", 59, 0).orElseThrow()).isEqualTo(1);
    }

    @Test
    void acceptsOneAdjacentTimeStepAndRejectsReplay() {
        String previousStepCode = service.codeAt(RFC_SECRET, 30);
        assertThat(service.matchingStep(RFC_SECRET, previousStepCode, 60, 0)).isPresent();
        assertThat(service.matchingStep(RFC_SECRET, previousStepCode, 60, 1)).isEmpty();
    }

    @Test
    void rejectsMalformedCodes() {
        assertThat(service.matchingStep(RFC_SECRET, "12AB", 59, -1)).isEmpty();
        assertThat(service.matchingStep(RFC_SECRET, null, 59, -1)).isEmpty();
        assertThatThrownBy(() -> service.matchingStep("invalid!", "123456", 59, -1))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void generates160BitBase32SecretsAndBuildsEncodedAuthenticatorUris() {
        String secret = service.newSecret();
        assertThat(secret).hasSize(32).matches("[A-Z2-7]{32}");
        assertThat(service.otpAuthUri("Pena Pay", "person+tag@example.com", secret))
                .contains("Pena%20Pay%3Aperson%2Btag%40example.com")
                .contains("algorithm=SHA1&digits=6&period=30");
        service.performDummyCheck();
    }
}
