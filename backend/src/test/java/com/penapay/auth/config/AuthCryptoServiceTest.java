package com.penapay.auth.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.SecureRandom;
import java.util.Base64;
import org.junit.jupiter.api.Test;

class AuthCryptoServiceTest {
    @Test
    void encryptsAndAuthenticatesTotpSecrets() {
        byte[] key = new byte[32]; new SecureRandom().nextBytes(key);
        AuthCryptoService crypto = new AuthCryptoService(Base64.getEncoder().encodeToString(key));
        crypto.initialize();

        String secret = String.valueOf(new char[] {
            'G', 'E', 'Z', 'D', 'G', 'N', 'B', 'V', 'G', 'Y', '3', 'T', 'Q', 'O', 'J', 'Q',
            'G', 'E', 'Z', 'D', 'G', 'N', 'B', 'V', 'G', 'Y', '3', 'T', 'Q', 'O', 'J', 'Q'
        });
        String encrypted = crypto.encrypt(secret);

        assertThat(encrypted).doesNotContain(secret);
        assertThat(crypto.decrypt(encrypted)).isEqualTo(secret);
        assertThat(crypto.encrypt(secret)).isNotEqualTo(encrypted);
        assertThat(crypto.keyedHash("invite:token")).isEqualTo(crypto.keyedHash("invite:token"));
    }

    @Test
    void rejectsInvalidKeySizesAndTamperedCiphertexts() {
        assertThatThrownBy(() -> {
            AuthCryptoService invalid = new AuthCryptoService(Base64.getEncoder().encodeToString(new byte[31]));
            invalid.initialize();
        }).isInstanceOf(IllegalStateException.class);

        byte[] key = new byte[32]; new SecureRandom().nextBytes(key);
        AuthCryptoService crypto = new AuthCryptoService(Base64.getEncoder().encodeToString(key));
        crypto.initialize();
        String encrypted = crypto.encrypt("secret");
        char last = encrypted.charAt(encrypted.length() - 1);
        String tampered = encrypted.substring(0, encrypted.length() - 1) + (last == 'A' ? 'B' : 'A');

        assertThatThrownBy(() -> crypto.decrypt(tampered)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> crypto.decrypt("unsupported" )).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void generatesOpaqueTokensAndFixedLengthKeyedHashes() {
        byte[] key = new byte[32]; new SecureRandom().nextBytes(key);
        AuthCryptoService crypto = new AuthCryptoService(Base64.getEncoder().encodeToString(key));
        crypto.initialize();

        String token = crypto.randomToken(32);
        String hash = crypto.keyedHash("invite:" + token);

        assertThat(token).hasSize(43).doesNotContain("=");
        assertThat(hash).hasSize(64).matches("[0-9a-f]{64}").doesNotContain(token);
        assertThat(crypto.keyedHash("refresh:" + token)).isNotEqualTo(hash);
    }
}
