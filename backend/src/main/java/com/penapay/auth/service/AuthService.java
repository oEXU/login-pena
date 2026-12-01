package com.penapay.auth.service;

import com.penapay.auth.config.AuthCryptoService;
import com.penapay.auth.domain.AuthChallengeEntity;
import com.penapay.auth.domain.LoginAttemptEntity;
import com.penapay.auth.domain.UserEntity;
import com.penapay.auth.domain.UserTotpEntity;
import com.penapay.auth.repository.AuthChallengeRepository;
import com.penapay.auth.repository.LoginAttemptRepository;
import com.penapay.auth.repository.UserRepository;
import com.penapay.auth.repository.UserTotpRepository;
import com.penapay.auth.web.ApiException;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {
    private static final UUID DUMMY_USER_ID = new UUID(0, 0);
    private static final Duration CHALLENGE_TTL = Duration.ofMinutes(5);
    private static final Duration ACCOUNT_WINDOW = Duration.ofMinutes(15);
    private final UserRepository users;
    private final UserTotpRepository totpRepository;
    private final AuthChallengeRepository challenges;
    private final LoginAttemptRepository attempts;
    private final AuthCryptoService crypto;
    private final TotpService totp;
    private final RecoveryCodeService recoveryCodes;
    private final RateLimitService rateLimits;
    private final AuditService audit;
    private final NotificationService notifications;

    public AuthService(UserRepository users, UserTotpRepository totpRepository, AuthChallengeRepository challenges,
                       LoginAttemptRepository attempts, AuthCryptoService crypto, TotpService totp,
                       RecoveryCodeService recoveryCodes, RateLimitService rateLimits, AuditService audit,
                       NotificationService notifications) {
        this.users = users; this.totpRepository = totpRepository; this.challenges = challenges;
        this.attempts = attempts; this.crypto = crypto; this.totp = totp; this.recoveryCodes = recoveryCodes;
        this.rateLimits = rateLimits; this.audit = audit; this.notifications = notifications;
    }

    @Transactional
    public IdentifyResult identify(String email, String ipAddress) {
        String normalized = email.trim().toLowerCase(Locale.ROOT);
        rateLimits.identify(ipAddress, normalized);
        Optional<UserEntity> found = users.findByEmailIgnoreCase(normalized);
        UUID lookupId = found.map(UserEntity::getId).orElse(DUMMY_USER_ID);
        Optional<UserTotpEntity> totpState = totpRepository.findByUserId(lookupId);
        UUID eligibleUser = found.filter(UserEntity::isEnabled)
                .filter(user -> totpState.map(UserTotpEntity::isConfirmed).orElse(false))
                .map(UserEntity::getId).orElse(null);
        totp.performDummyCheck();
        String emailHash = crypto.keyedHash("email:" + normalized);
        AuthChallengeEntity challenge = challenges.save(new AuthChallengeEntity(eligibleUser, emailHash,
                Instant.now().plus(CHALLENGE_TTL)));
        audit.record(eligibleUser, "AUTH_IDENTIFY", "ACCEPTED", ipAddress);
        return new IdentifyResult(challenge.getId(), "Informe o código do seu aplicativo autenticador", 300);
    }

    @Transactional(noRollbackFor = ApiException.class)
    public UserEntity verify(UUID challengeId, String code, String ipAddress) {
        Optional<AuthChallengeEntity> optionalChallenge = challenges.findByIdForUpdate(challengeId);
        AuthChallengeEntity challenge = optionalChallenge.orElse(null);
        String emailHash = challenge == null ? crypto.keyedHash("unknown-challenge:" + challengeId) : challenge.getEmailHash();
        String accountId = challenge == null || challenge.getUserId() == null ? null : challenge.getUserId().toString();
        rateLimits.verify(ipAddress, emailHash, accountId);
        Instant now = Instant.now();

        if (challenge == null || !challenge.isUsableAt(now)) {
            totp.performDummyCheck();
            audit.record(challenge == null ? null : challenge.getUserId(), "AUTH_VERIFY", "REJECTED", ipAddress);
            throw ApiException.unauthorized();
        }

        challenge.incrementAttempts();
        UserEntity user = users.findById(challenge.getUserId()).orElse(null);
        if (user == null || !user.isEnabled() || user.isLockedAt(now)) {
            totp.performDummyCheck();
            fail(user, challenge.getEmailHash(), ipAddress, now);
            throw ApiException.unauthorized();
        }

        UserTotpEntity totpState = totpRepository.findByUserIdForUpdate(user.getId()).orElse(null);
        if (totpState == null || !totpState.isConfirmed()) {
            totp.performDummyCheck();
            fail(user, challenge.getEmailHash(), ipAddress, now);
            throw ApiException.unauthorized();
        }

        String decryptedSecret = crypto.decrypt(totpState.getSecretCiphertext());
        OptionalLong acceptedStep = totp.matchingStep(decryptedSecret, code, now.getEpochSecond(), totpState.getLastAcceptedStep());
        boolean accepted = acceptedStep.isPresent();
        if (!accepted && code != null) accepted = recoveryCodes.consume(user.getId(), code);

        if (!accepted) {
            fail(user, challenge.getEmailHash(), ipAddress, now);
            throw ApiException.unauthorized();
        }
        acceptedStep.ifPresent(totpState::accept);
        challenge.consume();
        attempts.saveAndFlush(new LoginAttemptEntity(user.getId(), challenge.getEmailHash(), ipHash(ipAddress), true));
        audit.record(user.getId(), "AUTH_LOGIN", "SUCCESS", ipAddress);
        return user;
    }

    private void fail(UserEntity user, String emailHash, String ipAddress, Instant now) {
        UUID userId = user == null ? null : user.getId();
        attempts.saveAndFlush(new LoginAttemptEntity(userId, emailHash, ipHash(ipAddress), false));
        audit.record(userId, "AUTH_LOGIN", "FAILURE", ipAddress);
        if (user == null || user.isLockedAt(now)) return;
        long failures = attempts.countByUserIdAndSucceededFalseAndCreatedAtAfter(userId, now.minus(ACCOUNT_WINDOW));
        if (failures < 10) return;
        long lockPeriods = Math.min(1L << Math.min((failures - 10) / 10, 6), 96);
        user.setLockedUntil(now.plus(Duration.ofMinutes(15L * lockPeriods)));
        users.save(user);
        if (failures == 10) {
            audit.record(userId, "ACCOUNT_LOCK", "LOCKED", ipAddress);
            try { notifications.sendLockNotice(user.getEmail()); }
            catch (RuntimeException ignored) { /* Do not leak mail content or break the lockout transaction. */ }
        }
    }

    private String ipHash(String ipAddress) {
        return crypto.keyedHash("ip:" + (ipAddress == null ? "unknown" : ipAddress));
    }

    public record IdentifyResult(UUID challengeId, String message, int expiresInSeconds) { }
}
