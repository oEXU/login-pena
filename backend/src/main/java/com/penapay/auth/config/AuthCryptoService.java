package com.penapay.auth.config;

import jakarta.annotation.PostConstruct;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class AuthCryptoService {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final String encodedKey;
    private byte[] key;

    public AuthCryptoService(@Value("${auth.encryption-key}") String encodedKey) {
        this.encodedKey = encodedKey;
    }

    @PostConstruct
    void initialize() {
        try {
            key = Base64.getDecoder().decode(encodedKey);
        } catch (IllegalArgumentException exception) {
            throw new IllegalStateException("AUTH_ENCRYPTION_KEY must be base64 encoded.");
        }
        if (key.length != 32) throw new IllegalStateException("AUTH_ENCRYPTION_KEY must contain 32 bytes.");
    }

    public String encrypt(String plaintext) {
        byte[] nonce = new byte[12]; RANDOM.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            byte[] combined = Arrays.copyOf(nonce, nonce.length + ciphertext.length);
            System.arraycopy(ciphertext, 0, combined, nonce.length, ciphertext.length);
            return "v1." + Base64.getEncoder().encodeToString(combined);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Encryption operation failed.");
        }
    }

    public String decrypt(String encrypted) {
        if (encrypted == null || !encrypted.startsWith("v1.")) throw new IllegalStateException("Unsupported encrypted value.");
        try {
            byte[] combined = Base64.getDecoder().decode(encrypted.substring(3));
            if (combined.length < 29) throw new IllegalStateException("Invalid encrypted value.");
            byte[] nonce = Arrays.copyOfRange(combined, 0, 12);
            byte[] ciphertext = Arrays.copyOfRange(combined, 12, combined.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            return new String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException exception) {
            throw new IllegalStateException("Encrypted value could not be decrypted.");
        }
    }

    public String keyedHash(String value) {
        try {
            Mac derivation = Mac.getInstance("HmacSHA256");
            derivation.init(new SecretKeySpec(key, "HmacSHA256"));
            byte[] hashKey = derivation.doFinal("pena-auth:hmac-key:v1".getBytes(StandardCharsets.UTF_8));
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hashKey, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(("pena-auth:v1:" + value).getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Hash operation failed.");
        }
    }

    public byte[] randomBytes(int length) {
        byte[] value = new byte[length]; RANDOM.nextBytes(value); return value;
    }

    public String randomToken(int bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes(bytes));
    }
}
