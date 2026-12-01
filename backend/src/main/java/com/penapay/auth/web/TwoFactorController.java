package com.penapay.auth.web;

import com.penapay.auth.service.InviteService;
import com.penapay.auth.service.RecoveryManagementService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/2fa")
public class TwoFactorController {
    private final InviteService invites;
    private final RecoveryManagementService recoveryManagement;

    public TwoFactorController(InviteService invites, RecoveryManagementService recoveryManagement) {
        this.invites = invites; this.recoveryManagement = recoveryManagement;
    }

    @PostMapping("/setup")
    public InviteService.SetupResult setup(@Valid @RequestBody InviteTokenRequest request, HttpServletRequest http) {
        return invites.setup(request.inviteToken(), http.getRemoteAddr());
    }

    @PostMapping("/confirm")
    public Map<String, List<String>> confirm(@Valid @RequestBody ConfirmRequest request, HttpServletRequest http) {
        return Map.of("recoveryCodes", invites.confirm(request.inviteToken(), request.code(), http.getRemoteAddr()));
    }

    @PostMapping("/recovery-codes")
    public Map<String, List<String>> regenerate(@Valid @RequestBody RegenerateRequest request,
                                                 @AuthenticationPrincipal Jwt jwt, HttpServletRequest http) {
        UUID userId = UUID.fromString(jwt.getSubject());
        return Map.of("recoveryCodes", recoveryManagement.regenerate(userId, request.code(), http.getRemoteAddr()));
    }

    public record InviteTokenRequest(@NotBlank @Size(min = 43, max = 43) @Pattern(regexp = "[A-Za-z0-9_-]{43}") String inviteToken) { }
    public record ConfirmRequest(@NotBlank @Size(min = 43, max = 43) @Pattern(regexp = "[A-Za-z0-9_-]{43}") String inviteToken,
                                 @NotBlank @Pattern(regexp = "[0-9]{6}") String code) { }
    public record RegenerateRequest(@NotBlank @Pattern(regexp = "[0-9]{6}") String code) { }
}
