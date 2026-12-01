package com.penapay.auth.service;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.qrcode.QRCodeWriter;
import com.penapay.auth.config.AuthCryptoService;
import com.penapay.auth.domain.RecoveryCodeEntity;
import com.penapay.auth.domain.UserEntity;
import com.penapay.auth.domain.UserInviteEntity;
import com.penapay.auth.domain.UserTotpEntity;
import com.penapay.auth.repository.RecoveryCodeRepository;
import com.penapay.auth.repository.RefreshTokenRepository;
import com.penapay.auth.repository.UserInviteRepository;
import com.penapay.auth.repository.UserRepository;
import com.penapay.auth.repository.UserTotpRepository;
import com.penapay.auth.web.ApiException;
import java.io.ByteArrayOutputStream;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import javax.imageio.ImageIO;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class InviteService {
    private final UserRepository users;
    private final UserInviteRepository invites;
    private final UserTotpRepository totpRepository;
    private final RecoveryCodeRepository recoveryRepository;
    private final RefreshTokenRepository refreshTokens;
    private final AuthCryptoService crypto;
    private final TotpService totp;
    private final RecoveryCodeService recoveryCodes;
    private final NotificationService notifications;
    private final AuditService audit;
    private final RateLimitService rateLimits;
    private final String frontendUrl;

    public InviteService(UserRepository users, UserInviteRepository invites, UserTotpRepository totpRepository,
                         RecoveryCodeRepository recoveryRepository, RefreshTokenRepository refreshTokens,
                         AuthCryptoService crypto, TotpService totp, RecoveryCodeService recoveryCodes,
                         NotificationService notifications, AuditService audit, RateLimitService rateLimits,
                         @Value("${auth.frontend-url}") String frontendUrl) {
        this.users = users; this.invites = invites; this.totpRepository = totpRepository;
        this.recoveryRepository = recoveryRepository; this.refreshTokens = refreshTokens; this.crypto = crypto;
        this.totp = totp; this.recoveryCodes = recoveryCodes; this.notifications = notifications;
        this.audit = audit; this.rateLimits = rateLimits; this.frontendUrl = frontendUrl.replaceAll("/$", "");
    }

    @Transactional
    public void invite(String email, String ipAddress, UUID adminId) {
        String normalized = email.trim().toLowerCase(Locale.ROOT);
        if (users.existsByEmailIgnoreCase(normalized))
            throw new ApiException(HttpStatus.CONFLICT, "Convite não criado", "Não foi possível criar o convite.");
        UserEntity user = users.saveAndFlush(new UserEntity(normalized, "USER"));
        issueInvite(user, ipAddress, "USER_INVITE", adminId);
    }

    @Transactional
    public SetupResult setup(String rawToken, String ipAddress) {
        rateLimits.enrollmentSetup(ipAddress, inviteHash(rawToken));
        UserInviteEntity invite = findValidInvite(rawToken);
        UserEntity user = users.findById(invite.getUserId()).orElseThrow(ApiException::unauthorized);
        UserTotpEntity state = totpRepository.findByUserIdForUpdate(user.getId()).orElse(null);
        String secret;
        if (state != null && state.isConfirmed()) throw ApiException.unauthorized();
        if (state == null) {
            secret = totp.newSecret();
            state = totpRepository.save(new UserTotpEntity(user.getId(), crypto.encrypt(secret), false));
        } else {
            secret = crypto.decrypt(state.getSecretCiphertext());
        }
        try {
            String uri = totp.otpAuthUri("Pena Pay", user.getEmail(), secret);
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            MatrixToImageWriter.writeToStream(new QRCodeWriter().encode(uri, BarcodeFormat.QR_CODE, 260, 260), "PNG", output);
            audit.record(user.getId(), "TOTP_SETUP_STARTED", "SUCCESS", ipAddress);
            return new SetupResult(uri, "data:image/png;base64," + Base64.getEncoder().encodeToString(output.toByteArray()));
        } catch (Exception exception) {
            throw new IllegalStateException("The authenticator setup QR code could not be generated.");
        }
    }

    @Transactional(noRollbackFor = ApiException.class)
    public List<String> confirm(String rawToken, String code, String ipAddress) {
        rateLimits.enrollmentConfirm(ipAddress, inviteHash(rawToken));
        UserInviteEntity invite = findValidInvite(rawToken);
        UserEntity user = users.findById(invite.getUserId()).orElseThrow(ApiException::unauthorized);
        UserTotpEntity state = totpRepository.findByUserIdForUpdate(user.getId()).orElseThrow(ApiException::unauthorized);
        if (state.isConfirmed()) throw ApiException.unauthorized();
        String secret = crypto.decrypt(state.getSecretCiphertext());
        invite.incrementAttempts();
        var step = totp.matchingStep(secret, code, Instant.now().getEpochSecond(), -1);
        if (step.isEmpty()) {
            audit.record(user.getId(), "TOTP_SETUP_CONFIRM", "FAILURE", ipAddress);
            throw ApiException.unauthorized();
        }
        state.confirm(); state.accept(step.getAsLong()); invite.use();
        List<String> codes = recoveryCodes.replaceAll(user.getId());
        audit.record(user.getId(), "TOTP_SETUP_CONFIRM", "SUCCESS", ipAddress);
        return codes;
    }

    @Transactional
    public void resetAndInvite(UUID userId, String ipAddress, UUID adminId) {
        UserEntity user = users.findById(userId).orElseThrow(ApiException::unauthorized);
        refreshTokens.revokeUser(userId);
        recoveryRepository.deleteAllByUserId(userId);
        totpRepository.deleteById(userId);
        invites.deleteAllByUserId(userId);
        audit.record(userId, "ACCOUNT_RECOVERY_APPROVED", "SUCCESS", ipAddress);
        issueInvite(user, ipAddress, "TOTP_RESET_INVITE", adminId);
    }

    private void issueInvite(UserEntity user, String ipAddress, String event, UUID adminId) {
        String rawToken = crypto.randomToken(32);
        invites.saveAndFlush(new UserInviteEntity(user.getId(), crypto.keyedHash("invite:" + rawToken),
                Instant.now().plus(Duration.ofHours(24))));
        String link = frontendUrl + "/setup#" + rawToken;
        notifications.sendInvite(user.getEmail(), link);
        audit.record(adminId, event, "SENT", ipAddress);
    }

    private UserInviteEntity findValidInvite(String rawToken) {
        if (rawToken == null || rawToken.length() != 43) throw ApiException.unauthorized();
        UserInviteEntity invite = invites.findByTokenHashForUpdate(crypto.keyedHash("invite:" + rawToken))
                .orElseThrow(ApiException::unauthorized);
        if (!invite.isUsableAt(Instant.now())) throw ApiException.unauthorized();
        return invite;
    }

    private String inviteHash(String rawToken) {
        return crypto.keyedHash("invite:" + (rawToken == null ? "missing" : rawToken));
    }

    public record SetupResult(String otpauthUri, String qrCodeDataUrl) { }
}
