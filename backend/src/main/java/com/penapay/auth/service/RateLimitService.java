package com.penapay.auth.service;

import com.penapay.auth.config.AuthCryptoService;
import com.penapay.auth.web.ApiException;
import java.time.Duration;
import java.util.List;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Service;

@Service
public class RateLimitService {
    private static final DefaultRedisScript<Long> SCRIPT = new DefaultRedisScript<>("""
            local blocked = redis.call('PTTL', KEYS[2])
            if blocked > 0 then return blocked end
            local count = redis.call('INCR', KEYS[1])
            if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[2]) end
            if count > tonumber(ARGV[1]) then
              local excess = count - tonumber(ARGV[1])
              local multiplier = math.pow(2, math.min(excess - 1, 6))
              local ttl = math.min(tonumber(ARGV[3]) * multiplier, tonumber(ARGV[4]))
              redis.call('SET', KEYS[2], '1', 'PX', ttl)
              return ttl
            end
            return 0
            """, Long.class);

    private final StringRedisTemplate redis;
    private final AuthCryptoService crypto;

    public RateLimitService(StringRedisTemplate redis, AuthCryptoService crypto) {
        this.redis = redis; this.crypto = crypto;
    }

    public void identify(String ip, String email) {
        check("identify-ip", ip, 40, Duration.ofMinutes(15));
        check("identify-email", email, 12, Duration.ofMinutes(15));
    }

    public void verify(String ip, String emailHash, String accountId) {
        check("verify-ip", ip, 60, Duration.ofMinutes(15));
        check("verify-email", emailHash, 12, Duration.ofMinutes(15));
        if (accountId != null) check("verify-account", accountId, 10, Duration.ofMinutes(15));
    }

    public void enrollmentSetup(String ip, String inviteHash) {
        check("setup-ip", ip, 30, Duration.ofHours(1));
        check("setup-invite", inviteHash, 10, Duration.ofHours(1));
    }

    public void enrollmentConfirm(String ip, String inviteHash) {
        check("confirm-ip", ip, 30, Duration.ofHours(1));
        check("confirm-invite", inviteHash, 5, Duration.ofHours(24));
    }

    private void check(String scope, String value, int limit, Duration window) {
        String fingerprint = crypto.keyedHash(scope + ":" + (value == null ? "unknown" : value));
        List<String> keys = List.of("auth:rate:{" + fingerprint + "}:" + scope,
                "auth:block:{" + fingerprint + "}:" + scope);
        Long blockedForMs = redis.execute(SCRIPT, keys, Integer.toString(limit),
                Long.toString(window.toSeconds()), "30000", "3600000");
        if (blockedForMs != null && blockedForMs > 0) throw ApiException.rateLimited(blockedForMs);
    }
}
