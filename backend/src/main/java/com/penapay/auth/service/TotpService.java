package com.penapay.auth.service;

import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Locale;
import java.util.OptionalLong;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Service;

@Service
public class TotpService {
    private static final int STEP_SECONDS = 30;
    private static final int DIGITS = 6;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] DUMMY_SECRET = new byte[20];
    private static final byte[] DUMMY_CODE = "000000".getBytes(StandardCharsets.US_ASCII);

    public String newSecret() {
        byte[] bytes = new byte[20];
        RANDOM.nextBytes(bytes);
        return encodeBase32(bytes);
    }

    public OptionalLong matchingStep(String secret, String candidate, long epochSeconds, long lastAcceptedStep) {
        byte[] key = decodeBase32(secret);
        boolean validFormat = candidate != null && candidate.matches("[0-9]{6}");
        byte[] provided = validFormat ? candidate.getBytes(StandardCharsets.US_ASCII) : DUMMY_CODE;
        long current = Math.floorDiv(epochSeconds, STEP_SECONDS);
        long matchedStep = -1;
        for (long step = current - 1; step <= current + 1; step++) {
            byte[] expected = code(key, step).getBytes(StandardCharsets.US_ASCII);
            boolean matches = MessageDigest.isEqual(expected, provided);
            if (matches && step > lastAcceptedStep) matchedStep = step;
        }
        return validFormat && matchedStep >= 0 ? OptionalLong.of(matchedStep) : OptionalLong.empty();
    }

    public void performDummyCheck() {
        long step = System.currentTimeMillis() / 1000 / STEP_SECONDS;
        for (long candidateStep = step - 1; candidateStep <= step + 1; candidateStep++) {
            MessageDigest.isEqual(code(DUMMY_SECRET, candidateStep).getBytes(StandardCharsets.US_ASCII), DUMMY_CODE);
        }
    }

    public String otpAuthUri(String issuer, String account, String secret) {
        String label = URLEncoder.encode(issuer + ":" + account, StandardCharsets.UTF_8).replace("+", "%20");
        String encodedIssuer = URLEncoder.encode(issuer, StandardCharsets.UTF_8).replace("+", "%20");
        return "otpauth://totp/" + label + "?secret=" + secret + "&issuer=" + encodedIssuer
                + "&algorithm=SHA1&digits=6&period=30";
    }

    String codeAt(String secret, long epochSeconds) {
        return code(decodeBase32(secret), Math.floorDiv(epochSeconds, STEP_SECONDS));
    }

    private static String code(byte[] key, long step) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] digest = mac.doFinal(new byte[] {
                    (byte) (step >>> 56), (byte) (step >>> 48), (byte) (step >>> 40), (byte) (step >>> 32),
                    (byte) (step >>> 24), (byte) (step >>> 16), (byte) (step >>> 8), (byte) step
            });
            int offset = digest[digest.length - 1] & 0x0f;
            int binary = ((digest[offset] & 0x7f) << 24) | ((digest[offset + 1] & 0xff) << 16)
                    | ((digest[offset + 2] & 0xff) << 8) | (digest[offset + 3] & 0xff);
            int otp = binary % 1_000_000;
            return String.format(Locale.ROOT, "%0" + DIGITS + "d", otp);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("TOTP operation failed.");
        }
    }

    private static byte[] decodeBase32(String encoded) {
        String input = encoded.replace("=", "").toUpperCase(Locale.ROOT);
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        int buffer = 0, bits = 0;
        for (char ch : input.toCharArray()) {
            int value = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(ch);
            if (value < 0) throw new IllegalArgumentException("Invalid TOTP secret.");
            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8) { output.write((buffer >> (bits - 8)) & 0xff); bits -= 8; }
        }
        return output.toByteArray();
    }

    private static String encodeBase32(byte[] bytes) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        StringBuilder result = new StringBuilder();
        int buffer = 0, bits = 0;
        for (byte value : bytes) {
            buffer = (buffer << 8) | (value & 0xff);
            bits += 8;
            while (bits >= 5) { result.append(alphabet.charAt((buffer >> (bits - 5)) & 31)); bits -= 5; }
        }
        if (bits > 0) result.append(alphabet.charAt((buffer << (5 - bits)) & 31));
        return result.toString();
    }
}
